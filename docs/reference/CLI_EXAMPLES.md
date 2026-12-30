# CLI Examples and Operational Contracts

Detailed CLI examples and contract reference split from the root [README](../../README.md).

## CLI Examples

Install the composing primary-worktree guard only after the canonical v5
human-authorship `pre-push` dispatcher is present in Git's default hooks
directory:

```bash
mars worktree guard install --repo .
mars worktree guard verify --repo .
mars worktree guard uninstall --repo .
```

Install and verify require the active outer dispatcher to match the canonical
v5 bytes and exact `0755` mode. Every installed worktree-guard hook repeats
that check before repository or branch decisions and before invoking a
preserved hook. Re-running `install` safely upgrades an exactly intact guard
installed by the previous v3 payload, preserving its recorded prior-hook
backups; arbitrary or ambiguous payload, mode, state, or staged-file drift is
still refused. `uninstall` completes that same exact legacy upgrade before it
restores the recorded backups.

For an ordinary push, push-time refusal exists only while Git executes an outer
`pre-push` dispatcher that reaches the nested worktree guard. If all executable
bits are removed from the outer hook, Git skips it. If the outer hook is
replaced by an executable script that omits the nested invocation, Git runs
only that replacement; the nested guard and all other checks normally reached
through the dispatcher are bypassed for that push.

`mars worktree guard verify` detects either form of outer drift. Another
installed guard hook that Git still executes, such as `pre-commit` or
`pre-merge-commit`, also detects it. These checks provide defense in depth
against accidental or partial drift, not tamper-proof enforcement by local
hooks.

Inspect a repository:

```bash
cargo run -- repo map --repo . --json
cargo run -- repo map --semantic --repo . --json
cargo run -- repo megafile query --repo . --json
cargo run -- repo megafile seed --repo . --json
cargo run -- repo megafile query crates/mars/src/lib.rs --repo . --json
cargo run -- repo query symbol WorktreeManager --repo . --json
cargo run -- repo query path crates/mars/src/worktree.rs --repo . --json
cargo run -- repo query risk --path crates/mars/src/worktree.rs --repo . --json
```

`repo map` and `repo megafile query` are read-only. In particular, querying an
uninitialized repository reports `initialized=false` and does not create an
authentication key, state directory, lock, or telemetry snapshot. Size
telemetry is written only by the explicit `repo megafile seed` command. The
sampler is language-agnostic: it reads bounded regular repository files and
records bytes and physical lines, including binary files, without requiring a
Rust parser. The authenticated report exposes the bounded retained event
history as `records` plus current per-path `assessments`; events include size
samples, claims, merge collisions, and accepted decompositions.

All megafile thresholds are configurable with `--file-bytes`, `--file-lines`,
`--growth-bytes`, `--growth-lines`, `--claim-count`, `--collision-count`, and
`--activity-window-records`. When none is supplied, the JSON calibration is
`bootstrap_provisional`: the defaults are operating starting points, not
empirically calibrated policy. Any override labels the assessment
`configured`. Before using megafile blocking or decomposition acceptance in a
real run, operators must review authenticated telemetry produced by real
repository activity and revise the provisional values with explicit configured
thresholds; bootstrap values are not production acceptance criteria. Continue
revising configured values when later real-run size, claim, or collision data
shows that the calibration no longer represents the repository. History is
bounded to 16,384 logical records and authenticated
snapshot storage is also bounded; older logical events are evicted, so this is
operational recent history rather than an indefinite audit archive.

Managed worktree creation derives a capability-bound repository cleanliness
input at command start and creates a linked worktree when the primary is
observed clean. A dirty primary fails with the required remedy before the
worktree is created:

```bash
cargo run -- worktree create agent-a --repo . --json
cargo run -- worktree create agent-b --repo . --gc-max-count 10 --gc-max-age-seconds 604800 --json
cargo run -- worktree create task-r2 --repo . \
  --supersede-retry-predecessor --apply-retry-supersession \
  --o2-launch-retention-defaults --json
```

List worktrees:

```bash
cargo run -- worktree list --repo .
```

Dry-run lifecycle cleanup for completed managed worktrees and retained Rust build
artifacts:

```bash
cargo run -- worktree gc --repo . --dry-run --json
cargo run -- worktree gc --repo . --dry-run \
  --allow-untracked-path TASK.md --json
cargo run -- worktree gc --repo . --targets-only --dry-run --json
cargo run -- worktree gc --repo . --targets-only
cargo run -- worktree gc --repo . \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-worktree-root-id worktrees \
  --machine-global-correlation scheduled-worktree-gc \
  --max-count 10 --max-age-seconds 604800 --max-total-bytes 10737418240 --json
cargo run -- worktree gc --repo . \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-worktree-root-id worktrees \
  --machine-global-correlation manual-worktree-gc \
  --keep-targets
```

GC classifies tracked changes separately from untracked-only paths. Tracked
changes always protect the lane. Untracked-only lanes are also protected by
default and report their complete bounded path set; full-lane cleanup is
eligible only when every such path exactly matches a repeatable
`--allow-untracked-path <repo-relative-path>` value. This is an exact path list,
not a glob or blanket ignore, and is bounded to 128 entries and 64 KiB in
aggregate because a workspace sweep copies it into each per-root report.
Repository-ignored files are included in this classification and need the same
exact authorization. Only documented MARS runtime categories (`target/`,
`.mars/`, `.mars-cache/`, and the `.agent[s]` temp/storage/live roots) remain
separately disposable. An
untracked file may be a worker's only copy of real output. Apply mode repeats
the bounded status classification immediately before journaling full-lane
removal and protects the lane if a new tracked or unapproved untracked path
appeared. GC removal records the exact, platform-lossless clean or untracked-path
classification and the target's absent/present filesystem identity in its
authenticated recovery journal, then revalidates both immediately before
quarantine. New explicit removals record a distinct origin. Explicit `--force`
bypasses dirtiness but never target liveness; a legacy operation with no origin
is always ambiguous in every unfinished recovery phase and cannot continue until
the operator reruns the explicit force-removal command to reauthorize it. That
command replaces the pending branch-deletion choice with its current explicit
choice rather than inheriting a stale journal value. GC also keeps
worktrees with
active MARS execution leases or active path claims for the same agent id.
Without retention filters, every eligible inactive managed worktree is selected
for removal. `--max-total-bytes` adds a size dimension to `--max-count` and
`--max-age-seconds`: after age/count exclusions, GC walks eligible lanes from
newest to oldest and retains the newest prefix whose combined apparent size is
within the byte budget. Protected or otherwise ineligible lanes are not charged
to that retention budget, so it is not a global on-disk ceiling. Apparent size
is filesystem metadata length, not allocated blocks or a promise about physical
disk space, and sums descendants only rather than the lane root inode itself.
The report exposes the
apparent bytes considered and estimates for bytes reclaimable and actually
reclaimed; full-lane estimates already include `target/`, while target-only
estimates count only `target/`, so they are not double-counted. Sizing is a
bounded, descriptor-relative, non-symlink-following walk; Linux additionally
confines the walk to the lane's exact mount. A timeout, limit, unsupported
platform, invalid target binding, or other sizing failure reports
`size_measurement_failed` and protects that lane instead of guessing. Retained
clean worktrees keep the checkout but lose their `target/` directory unless
`--keep-targets` is set. A second pass prunes
unregistered direct-child directories left under the managed worktree root. A
destructive second pass requires the three-part machine-global binding above, treats
all discovered orphans as one preflight set, and uses recoverable quarantine rather
than direct deletion. Dry-run discovery remains non-mutating and does not require the
binding.

The byte counters cover authenticated managed lanes and managed `target/`
cleanup only; orphan quarantine is reported by orphan counts and is not included
in the byte estimates. Creation-time size retention reserves the newly created
lane before considering older lanes. If that new lane alone exceeds the budget,
it remains reserved and the effective byte allowance for older lanes is zero.

`--targets-only` removes eligible `target/` directories while retaining every
managed lane, branch, untracked file, and registered association. Because it is
a separate operation, it rejects `--keep-targets`, every retention filter
(including `--max-total-bytes`),
untracked-path allowances, and machine-global orphan-cleanup bindings, and it
does not run orphan pruning. Active claims and active leases still protect the
target. Tracked changes protect it only when a changed tracked path lies inside
`target/` or when the tracked changes differ from those seen when the lane was
first examined; otherwise a tracked-dirty lane, such as a finished supervised
Worker lane whose candidate is its uncommitted diff, is eligible because the
lane and all of its files remain. An untracked-only lane does not require an
allowlist for the same reason. On Linux, every target deletion scans a
bounded `/proc` snapshot for same-user processes. Explicit `CARGO_TARGET_DIR`
values are resolved in the process's own view: absolute paths through
`/proc/<pid>/root` and relative paths through `/proc/<pid>/cwd`. Canonical path
containment and bounded ancestor identity checks in both directions detect
aliases across mount namespaces without assuming textual path equality. Process
paths retain their `/proc/<pid>/root` access path for identity checks. Observer
canonical-path comparisons are used only when the process and observer mount
namespace identities match; a different namespace relies on rooted filesystem
identities and incomplete evidence is unknown. The
detector also parses bounded process command lines for split and `--name=value`
forms of Cargo's `--target-dir` and `--manifest-path` and rustc's `--out-dir`.
An explicit output under the target is live; a manifest inside the lane with no
explicit output protects the default Cargo target. The fallback association
scan always runs, even after a readable environment or command line has no
explicit target: a cargo/rustc/rustdoc/sccache-like process with a `cwd` inside
the lane protects the default Cargo target, while a process `cwd`, executable,
or readable file descriptor inside the target is live. File descriptors are
read with `readlink`; recognized non-filesystem `pipe`, `socket`, `anon_inode`,
and synthetic `memfd` or `dmabuf` targets are skipped, while deleted filesystem
links under the target still protect it. Environment, command-line, cwd,
executable, file-descriptor, bound, read, or timeout failures are unknown, not
clear for a possible build process. Linux user-manager helpers, non-build
systemd user services, and non-build processes with a readable command line but
an unreadable mount namespace are skipped because they do not execute build
work themselves; any cargo/rustc descendant remains a separately scanned
process. A live match is reported as `live_target`; an incomplete,
oversized, timed-out, or unreconciled scan is reported as
`target_liveness_unknown`, and both refuse deletion. Reports include bounded
typed PID, source, and cause evidence in JSON and human output.

The target directory's filesystem identity is bound before the liveness probe.
Target-only deletion passes that expected identity into the handle-relative tree
remover, and full-lane deletion rechecks it immediately before recording the
removal operation. Replacement is reported as `target_identity_changed` and the
lane is retained. The same protections apply to a target included in full-lane
removal. Recovery from a prepared removal rebinds the source, refuses any GC
target absent/present or identity change, reruns the real liveness detector for
every target including explicit-force removals, and revalidates the exact GC
dirtiness state before quarantine. On non-Linux platforms the detector conservatively reports
unknown, so target deletion remains disabled until a native detector is
implemented. These checks run at the removal boundary to narrow the race, but a
non-cooperating process can still start or create output after the final check.

Sweep every repository group beneath one workspace. The first command is a
dry-run because workspace sweeps never remove anything unless `--apply` is
explicitly supplied:

```bash
cargo run -- worktree sweep --workspace /exact/path/to/workspace --json
cargo run -- worktree sweep --workspace /exact/path/to/workspace \
  --apply --max-count 10 --max-age-seconds 604800 --json
cargo run -- worktree sweep --workspace /exact/path/to/workspace \
  --apply --keep-targets
```

The sweep authenticates grouped roots at the exact creation default
`<repo>/.mars/worktrees/<sanitized-repo-name>` and the legacy parent-workspace
`<repo-parent>/.mars/worktrees/<sanitized-repo-name>` layout. It also recognizes
the exact canonical manual `.worktrees` child of either the workspace repository
itself or a direct repository child; custom per-creation roots have no persisted
repository-level configuration to discover. The aggregate report identifies
each root kind and distinguishes roots that were inspected from roots skipped
before GC and roots whose GC attempt failed. `discovery_status` is
`no_roots_discovered` for a total miss and `roots_discovered` even when every
inspected root has zero actions; human output prints an explicit warning for the
former. Each root includes its resolved repository when available, a typed
failure when resolution or GC fails, and its nested GC summary. A failure in one
root does not stop later roots from being inspected. Retention flags and
`--keep-targets` are passed independently to each discovered root, so
`--max-count` and `--max-total-bytes` are per-root limits and dirty worktrees or
lanes with active leases or claims remain protected. Existing machine-global quarantine gates
also remain in force; the sweep does not weaken them. A workspace-managed group
is associated only with one of those exact grouped roots. A primary that is the
workspace itself is admitted only for its exact new default group; the parent
workspace still discovers legacy groups and each direct child's new default.
`<repo>/.mars/worktrees` itself is not adopted as a lane root, and the sweep does
not search deeper repository descendants.

Repository-local dry-runs also preview healthy Git-registered lanes that predate
the authenticated MARS worktree registry. A stale linked-worktree child cannot
override the exact primary-repository association used to discover that root.
When the host cannot open legacy MARS state safely, the root remains a typed
`failed` result, but the nested dry-run report still classifies registered lanes
and exposes exact untracked paths, byte estimates, merge state, and target
liveness. The fallback status probe is read-only and ignores ignored files, like
ordinary `git status`; it exists only to make legacy lanes visible. It never
grants apply-mode removal authority: destructive sweep still requires a valid
authenticated MARS binding and safe private state.

Run the repository-local lifecycle scheduler only with the automation features
that the operator intends to inspect. The scheduler is dry-run by default, and
every feature is off by default, so the bare command preserves the existing
manual `worktree gc` and artifact-prune behavior:

```bash
cargo run -- worktree lifecycle --repo . --json
cargo run -- worktree lifecycle --repo . \
  --auto-reap-merged --trunk-ref refs/heads/main \
  --retry-successor issue-65-r2 \
  --startup-reconciliation --o2-launch-retention --json
cargo run -- worktree lifecycle --repo . --apply \
  --auto-reap-merged --trunk-ref refs/heads/main \
  --startup-reconciliation \
  --destructive-reconciliation \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-worktree-root-id worktrees \
  --machine-global-correlation lifecycle-2026-08-12 --json
```

The report aggregates worktree classification/reclamation, startup
reconciliation, and scheduled artifact retention into one human summary or one
JSON document. `--apply` is required before any enabled lifecycle action can
mutate state. Merged and retry-predecessor lanes still pass through the ordinary
GC cleanliness, exact untracked-path allowlist, size, target-liveness, active
lease, active claim, and machine-global quarantine guards. Retry derivation is
from the exact `--retry-successor <AGENT_ID>`; both generations must have live,
verified authenticated bindings under one root and one canonical branch
family. A missing, stale, or ambiguous generation is reported and retained.
Worktree creation can invoke that same classifier with
`--supersede-retry-predecessor`; destructive reaping remains a separate
`--apply-retry-supersession` opt-in once capability-bound production creation
is available.

Merged-lane automation requires an exact local reference such as
`--trunk-ref refs/heads/main`. It never treats an arbitrary current or detached
`HEAD` as trunk, and it re-resolves ancestry at the deletion boundary. An apply
backed by the required reviewed preview only applies a patch to the primary
checkout and does not advance the trunk reference. An apply using
`--auto-reap-merged`, `--trunk-ref ...`, and
`--reviewed-watermark <unchanged-preview.json>` therefore reports a
just-applied lane as unmerged. After the integration commit or fast-forward, a
finalization rerun classifies and, with `--apply-auto-reap`, reaps the fully
merged lane. The post-reap Git prune pass is limited to the exact selected lane;
unrelated stale registrations are counted as protected and left intact.

The `--o2-launch-retention` profile schedules only the actual O2-launch run
store: it keeps the newest 10 runs and gives idle unfinalized artifacts a
seven-day grace. Managed worktree metadata has no trustworthy O2-origin tag, so
this flag deliberately does not broaden worktree deletion to every managed
lane. Merged-lane retention is independently explicit through
`--auto-reap-merged`, `--trunk-ref`, and the worktree age/count/apparent-byte
limits. Artifact count/grace can be overridden with `--artifact-keep` and
`--artifact-unfinalized-grace-seconds`; artifact age and apparent-byte ceilings
are also available. Artifact safety decisions are
never inferred: `--reclaim-unverifiable` and
`--acknowledge-external-writers-stopped` are separately named opt-ins and are
rejected unless `--o2-launch-retention` schedules artifact pruning. Do not
acknowledge stopped external writers while any same-UID writer may still append
to that store.

Startup reconciliation distinguishes authenticated records whose expected
directory or Git registration is missing, exact authenticated stale Git
registrations, and direct on-disk lane directories that are present under a
known or explicitly selected managed root but deregistered. Detection and reporting require
`--startup-reconciliation`. Destructive resolution requires all three of
`--startup-reconciliation`, `--destructive-reconciliation`, and `--apply`, and
then remains subject to authenticated identity, pending-operation recovery,
active claims, active execution leases, and apply-boundary state rechecks.
Missing-both records are forgotten without deleting their preserved branch;
an exact missing-path Git registration is pruned individually. Present
deregistered directories are never deleted directly: they require the reviewed
machine-global config/root/correlation binding and move into recoverable
quarantine. Unauthenticated Git registrations, duplicate names across roots,
and other unverifiable findings fail closed and remain visible in the aggregate
report.

Perform explicitly authorized force cleanup and delete a MARS-owned branch:

```bash
cargo run -- worktree remove agent-a --repo . --force --delete-branch
```

Claim paths for an agent:

```bash
cargo run -- sync claim agent-a src README.md --repo . --json
cargo run -- sync claim agent-b src/large.c --repo . --file-lines 2000 --claim-count 4 --json
```

Claims remain backward compatible at the top-level JSON fields and also return
the typed `claim` and `warnings` fields. A threshold crossing is warn-only at
claim time; it does not weaken or bypass the exclusive claim gate. The
authenticated claim is committed first and its claim-frequency event is then
written to the authenticated megafile history. If that second write fails, the
command fails closed and states that the claim token remains durable; inspect
`sync status` and explicitly release that token before retrying instead of
blindly creating a second claim. The event journal is observability only and is
not a megafile authority.

Check the current owner for a path:

```bash
cargo run -- sync owner crates/mars/src/lib.rs --repo .
```

List active claims:

```bash
cargo run -- sync status --repo . --json
```

Release one claim by token:

```bash
cargo run -- sync release 1 --repo .
```

Release all claims for an agent:

```bash
cargo run -- sync release-agent agent-a --repo .
```

Existing local orchestration plans use the hidden `orchestrate` compatibility
commands below. For new goal-based tasks, use `mars plan` and `mars run`.

```json
{
  "default_timeout_seconds": 600,
  "worktree_reuse_policy": "clean",
  "repo_validation_commands": [
    {
      "name": "repo smoke",
      "command": "cargo test",
      "timeout_seconds": 300
    }
  ],
  "agents": [
    {
      "id": "agent-a",
      "paths": ["src"],
      "command": "cargo test",
      "validation_commands": [
        {
          "name": "agent fmt",
          "command": "cargo fmt -- --check",
          "timeout_seconds": 60
        }
      ],
      "env": {
        "RUST_BACKTRACE": "1"
      }
    },
    {
      "id": "agent-b",
      "paths": ["README.md"],
      "depends_on": ["agent-a"],
      "timeout_seconds": 60,
      "command": "printf '# Updated\\n' > README.md"
    }
  ]
}
```

```bash
cargo run -- orchestrate validate plan.json --json
cargo run -- orchestrate run plan.json --repo . --jobs 2 --patch-dir .mars/patches --reuse clean --run-id demo --checkpoint-dir .mars/checkpoints --json
cargo run -- orchestrate resume .mars/checkpoints/demo.json --repo . --plan-file plan.json --jobs 2 --patch-dir .mars/patches --json
```

The orchestrator validator checks that plan paths do not overlap, dependencies
are known and acyclic, commands are non-empty, and timeouts are positive.
Verified `orchestrate run` derives the capability-bound repository cleanliness
input before assignment worktrees are created; a dirty primary repository is
refused with the required remedy. Execution
creates or reuses a linked worktree for each agent id according to
`worktree_reuse_policy` or CLI `--reuse`, claims all requested paths before
running commands, runs dependency-ready agents up to `--jobs`, and releases
claims at the end. A failed agent skips only its transitive dependents;
independent branches continue. Dependency edges control execution order and
failure propagation only: predecessor edits are not injected into a dependent
agent's worktree, which starts from the captured run base. Use `--keep-claims`
to leave acquired claims active for debugging.
`clean` is the default reuse policy, `required` requires existing clean
worktrees, `fresh` refuses existing worktrees, and `reset` moves a clean,
unclaimed stale worktree to the current primary HEAD while refusing dirty,
untracked, or actively claimed worktrees.

Run summaries include command status, duration, timeout state, changed paths,
unclaimed changed paths, captured stdout/stderr summaries, candidate bindings,
and optional patch paths. Each agent's `validation_commands` sees that agent's
bound candidate state. A validation command that changes Git-visible candidate
state fails validation, even when the command otherwise exits successfully.
`--patch-dir` writes the already captured per-agent binary patch against the run
base, the primary HEAD captured for that run.

Repo-level validation materializes the exact successful, non-overlapping agent
patch set in plan order into a disposable managed worktree based on the captured
run base; it never runs against or writes the primary worktree. The summary and
checkpoint bind this target to the base object id, combined diff digest, changed
paths, candidate count, and patch sizes. Repo validation also fails if it mutates
that materialized state. A run with no candidate changes records and validates
an explicit base-only target.

Patch and checkpoint output roots are created owner-private when absent. An
existing root must be owned by the current user with mode `0700`; output leaves
are `0600`, single-link regular files. Roots overlapping a child worktree are
refused, and patch/checkpoint writes retain descriptor capabilities instead of
reopening post-child paths.

`mars orchestrate resume <checkpoint-file>` treats the external JSON file only
as a bounded repository-locator/reference envelope. Its repository binding and
MAC are verified before the journal run id, plan path, or saved state becomes
authoritative. The owner-private v3 journal lives under the repository common
directory, holds a full-lifecycle exclusive run lock, and uses immutable,
contiguous, previous-MAC-linked records plus an authenticated durable head.
This detects mutation, truncation, duplication, and reordering relative to the
current authenticated head. The guarantee depends on the owner-private state
root remaining secret and being hidden from child processes; without an
external monotonic anchor it cannot detect rollback to an older coherent
record prefix and matching authenticated head under the same key, nor
restoration of an entire older valid key, journal, and head snapshot by an
attacker who obtained them.

Resume also requires the filename, repository, primary HEAD, plan snapshot, and
worktree bindings to match. A `command_started` record without a durable
completion is an uncertain outcome and is never retried automatically. A
completed command carries an exact worktree-state binding; resume compares the
live state to it, reruns validation, and recaptures the candidate without
rerunning the command. Completed candidates and repo validation are recaptured
and rerun before success is restored. Unauthenticated checkpoint v1/v2 files
are refused with guidance to start a new v3 run.

Collect and preview agent output:

```bash
cargo run -- worktree diff agent-a --repo . --json
cargo run -- worktree diff agent-a --repo . --claim src --full-diff --json
cargo run -- orchestrate collect summary.json --repo . --json
cargo run -- merge preview agent-a --repo . --claim src --json
cargo run -- merge preview agent-a --repo . --claim src --validation-report validation.json --json
cargo run -- merge preview agent-a --repo . --claim src --require-validation --validation-report validation.json --json
cargo run -- merge preview agent-a --repo . --claim src/large.c --block-megafiles --json
```

### Reviewed merge apply workflow

Every CLI apply uses a mandatory three-stage workflow:

1. Run `merge preview --json` with the source, target, claims, validation
   evidence, megafile policy, decomposition evidence, and force choices intended
   for the apply, and redirect the complete JSON output to a file outside the
   repository.
2. Have a reviewer with the project's integration authority inspect that entire
   file. Do not edit, regenerate, truncate, or replace it after review.
3. Run `merge apply` with the corresponding options and pass either that same
   unchanged file or a one-field JSON object containing its unchanged nested
   `freshness_watermark` through `--reviewed-watermark`. Extraction does not
   replace or precede the authority review of the complete preview.

For example, validate external evidence, review the complete captured preview,
then apply only that reviewed candidate:

```bash
REVIEWED_PREVIEW="$(mktemp)"
cargo run -- merge preview agent-a --repo . --claim src \
  --validation-report validation.json --json > "$REVIEWED_PREVIEW"
# Stop here for the required authority review of the complete file.
cargo run -- merge apply agent-a --repo . --claim src \
  --validation-report validation.json \
  --reviewed-watermark "$REVIEWED_PREVIEW" --json
```

Candidate validation, merged-lane reaping, megafile decomposition, and force
options use the same preview-review-apply sequence. Each example below requires
the authority review at the marked stop before its apply command:

```bash
REVIEWED_PREVIEW="$(mktemp)"
cargo run -- merge preview agent-a --repo . --claim src \
  --require-validation --validation-command "cargo test" --json \
  > "$REVIEWED_PREVIEW"
# Stop here for authority review; leave the file unchanged.
cargo run -- merge apply agent-a --repo . --claim src \
  --require-validation --validation-command "cargo test" \
  --reviewed-watermark "$REVIEWED_PREVIEW" --json

REVIEWED_PREVIEW="$(mktemp)"
cargo run -- merge preview agent-a --repo . --claim src \
  --auto-reap-merged --trunk-ref refs/heads/main --apply-auto-reap --json \
  > "$REVIEWED_PREVIEW"
# Stop here for authority review; leave the file unchanged.
cargo run -- merge apply agent-a --repo . --claim src \
  --auto-reap-merged --trunk-ref refs/heads/main --apply-auto-reap \
  --reviewed-watermark "$REVIEWED_PREVIEW" --json

REVIEWED_PREVIEW="$(mktemp)"
cargo run -- merge preview split-large-c --repo . \
  --claim src/large.c --claim src/large/ --block-megafiles \
  --decomposition-target src/large.c \
  --decomposition-run-id issue19-split-large-c --json \
  > "$REVIEWED_PREVIEW"
# Stop here for authority review; leave the file unchanged.
cargo run -- merge apply split-large-c --repo . \
  --claim src/large.c --claim src/large/ --block-megafiles \
  --decomposition-target src/large.c \
  --decomposition-run-id issue19-split-large-c \
  --reviewed-watermark "$REVIEWED_PREVIEW" --json

REVIEWED_PREVIEW="$(mktemp)"
cargo run -- merge preview agent-a --repo . --claim src \
  --force-dirty-primary --force-stale-base --force-unclaimed-edits --json \
  > "$REVIEWED_PREVIEW"
# Stop here for authority review; leave the file unchanged.
cargo run -- merge apply agent-a --repo . --claim src \
  --force-dirty-primary --force-stale-base --force-unclaimed-edits \
  --reviewed-watermark "$REVIEWED_PREVIEW" --json
```

The nested v2 freshness watermark embeds the reviewed target primary HEAD,
index, and worktree state; source agent identity and HEAD; candidate snapshot
and diff; and a SHA-256 identity that binds the complete base preview. The
top-level `review_intent`, which is included in that base-preview digest, binds
the exact ordered candidate validation commands, the
require-validation-after-command choice, and the lifecycle/reap choices. After
the complete preview receives authority review,
`--reviewed-watermark` accepts either that unchanged full output or an extracted
one-field object containing its unchanged nested watermark. Apply re-captures
current state only to compare it with that evidence. The recapture is not an
implicit reviewed preview. Missing, malformed, stale, or substituted evidence
is refused before the primary worktree is mutated, including a different
complete preview for an otherwise unchanged candidate. A raw top-level
watermark object is not accepted.

All public Rust direct-apply wrappers fail closed before repository access.
Mutation requires guarded CLI loading of a previously emitted, reviewed full
preview or a one-field object containing its nested `freshness_watermark`.

The current `merge preview --json` and `merge apply --json` producer contracts
are v2. Mandatory exact review binding changes both the wire shape and
accepted behavior, so it is a breaking correction rather than a compatible v1
extension. Review-evidence refusal envelopes carry an unambiguous top-level
`version: 2`; ordinary matched apply reports remain disjoint and carry their
v2 base preview instead of a top-level refusal version. The v1 merge-preview
and merge-apply schemas remain historical contracts only. Repository-map,
semantic, and supervisor contracts retain their existing documented versions,
while the current evaluation producer emits v3; v1 and v2 remain historical
contracts because closing the contract required breaking changes.

After review evidence is accepted, merge apply still refuses dirty primary
worktrees, stale agent bases, unclaimed edits, validation failures, and apply
conflicts unless the matching explicit force flag is passed. Apply-check failures
themselves are still blocking unless `--force-apply-conflicts` allows a
successful three-way apply check.

Megafile merge policy is also warn-only by default. `safety.megafile_warnings`
contains the authenticated threshold assessments without changing readiness.
`--block-megafiles` makes threshold-crossing changed paths blocking. For CLI
schema compatibility this policy currently reuses the existing
`excluded_reference` `ApplyBlocker`; its `ApplyBlockerDetail` is unambiguous:
the exact paths, a megafile-specific message, available validation
reports/commands, and a `megafile_decomposition` next-safe operation are
included, while `safety.megafile` and `safety.megafile_warnings` carry the
typed assessment. A future dedicated `megafile_threshold_exceeded` blocker
would require a coordinated versioned update of all exhaustive blocker
consumers.

`merge preview` never records a collision. During
`merge apply --reviewed-watermark <unchanged-preview.json>`, after the reviewed
preview is accepted, apply records paths when its direct check detects a
collision, including the direct-check failure that is allowed to continue via a
successful opt-in three-way check. That write uses the authenticated durable
megafile store before a blocked merge decision is returned. An authenticity or
persistence failure aborts the decision and never turns a blocked merge into an
apply.

### Public gate-denial contract

`gate_denial::GateDenial` is the versioned public envelope for passing a gate
denial to correction consumers. It carries a typed reason family, derived
retryability, canonical verified owner/path context, a typed `GateCheckSource`,
a responsible route, and a typed non-executable next-safe operation. The public
source discriminator distinguishes claim acquisition, budget admission, auditor
and future approval review, validation, primary drift, Git apply check, merge
scope, validation binding and state, sandbox policy, containment, primary
integrity, and external side effects without parsing prose. Reason/source
mismatches are rejected by both constructors and validated deserialization.

The public budget-admission reason carries a `BudgetAdmissionDenial` drawn from
a finite, value-free set: `new_dispatch_stopped`, `missing_cost_estimate`,
`hard_token_ceiling`, or `hard_cost_ceiling`. Numeric limits, reservations, and
consumption remain in the structured run-budget report instead of becoming part
of the denial's stable identity. Every budget-admission denial is `not_retryable`,
routes to the child or controller, and derives
`NextSafeOperation::ReviewRunBudgetAndStartNewRun`
(`review_run_budget_and_start_new_run` on the serialized surface). A new run
may start only after the budget or scope is corrected.

Sandbox denials carry the existing `SandboxDenialEvidence` type without a second
schema. Its evidence-level retryability is reporting data, not execution
authority: `GateDenial::from_sandbox_denial` always fails closed as
`not_retryable` and escalates sandbox policy. A future retry would require a
separate trusted supervisor-created execution context that this module does not
provide. Containment failure, primary-integrity failure, and ambiguous or
completed external effects are also unconditionally non-retryable.

Merge callers should adapt `ApplyBlockerDetail` or `ApplyBlocker` before
flattening anything to prose and must supply the trusted typed source check. The
adapter uses only blocker kind, blocked disposition, failed check status,
source, and canonical paths. Reviewer messages, validation diagnostics,
validation commands, and the legacy free-text `next_safe_operation` are never
inputs to corrective-prompt rendering.

Routing is explicit and fixed:

| Denial family                                  | Responsible route      |
| ---------------------------------------------- | ---------------------- |
| Pre-launch claim-acquisition conflict          | Planner or parent      |
| Budget admission                               | Child or controller    |
| Auditor or validation repair                   | Child or controller    |
| Merge remediation, including `unclaimed_edits` | Integration controller |

The dedicated `from_claim_conflict` constructor creates the pre-launch
claim-conflict family with its typed narrow-or-replan operation. Merge-phase
`ApplyBlocker::UnclaimedEdits` is merge remediation and never routes to the
planner/parent.

Containment and sandbox escalation also route to the child/controller.
Primary-integrity and external-side-effect reconciliation route to the
integration controller. Corrective prompts contain only fixed policy vocabulary
plus validated canonical identities and JSON-quoted repository-relative paths.

The stable denial ID is a deterministic SHA-256 identity of envelope version,
typed reason, typed source check, and canonical verified context. It deliberately
excludes the correction-correlation ID. Issue 28 lifecycle consumers should
therefore dedupe the same denied condition by stable denial ID while using the
separately validated correction-correlation ID to associate events with one
correction attempt. Starting a new correction lifecycle changes the correlation
ID, not the stable denial ID; changing the reason, source check, or verified
context changes the stable ID.

`--decomposition-target` never self-authorizes decomposition work. It must be
paired with `--decomposition-run-id` naming a verified finalized supervise
artifact. That run must be real/publishable and accepted successful, and its
accepted O1 id must equal the merge candidate agent id. The exact candidate,
supervisor, O1, and successful typed worker `files_changed` sets must all equal
the target plus the completion's normalized non-empty `replacement_paths`.
The worker completion must match the accepted child aggregation and supervisor
final `decomposition_candidates`, while the parent-launched accepted read-only
auditor must cover the worker and every candidate path. This reuses the
authenticated finalized artifact reader; an arbitrary JSON report, unfinished
run directory, fake run, bare target, mismatched agent, or unrelated extra edit
is rejected.

The worker and child cannot self-assert the content identity. After path,
journal, and diff inspection, the supervisor uses the isolated two-matching
candidate snapshot gate to derive the full candidate validation binding
(primary HEAD, agent HEAD, merge base, agent id, and raw-diff object id), writes
that binding into the normalized completion evidence before launching the
parent auditor, and re-captures it after the auditor. A missing capture or any
content, path, or base change across that review fails the run before
finalization.

Merge independently re-captures the current candidate under the same isolated
two-matching snapshot gate and requires its full canonical binding to equal the
supervisor-derived binding in the authenticated finalized run. Thus changing
target or replacement bytes after review is rejected even when the exact path
set and run id are reused. The exact target must also be modified smaller than
its primary candidate base or deleted. Every evidence-bound replacement must
be a new regular file absent from that base and non-empty in the candidate.
Only those evidence-bound replacement paths are recorded; ordinary changed
paths cannot be relabeled as decomposition output. The target also must be the
exact authenticated threshold-crossing path and have an exact (not merely
ancestor) path claim. All ordinary dirty-primary, stale-base, claim,
validation, review, and apply gates remain in force; verified evidence bypasses
only its target's opt-in megafile policy blocker. An
`accepted_decomposition` history event is written only after the primary patch
was successfully applied. A blocked/failed/no-op candidate cannot create it.
If the post-apply authenticated write fails, the command reports that the merge
was already applied and must not be retried blindly. The accepted event starts
a new activity/size epoch; run a later explicit seed to establish the new file
size baseline.

When an apply check reports overlapping paths, both commands add
`safety.semantic_conflicts` to the existing JSON report. The parser-backed Rust
map identifies touched symbols, impls, modules, imports, and signature changes;
the existing semantic risk query supplies dependency impacts and impacted
files. Import-only and conservative formatting-only overlaps are low risk.
`advisory=true` means this classification never changes readiness or force
behavior. `degraded`, `confidence`, and `notes` expose unsupported paths, parse
errors, or bounded truncation instead of presenting an unresolved overlap as a
confident classification.

Validation failures are considered when validation reports are supplied from
collected run summaries or from direct `--validation-report` JSON files.
External validation JSON may be a single report, an array, an object with
`validation`,
`validations`, or `reports`, or an orchestration summary with per-agent
validation. Those legacy forms remain useful as advisory evidence, but they are
unbound and do **not** satisfy `--require-validation`. Required external
evidence must use an envelope whose `validation_binding` is copied verbatim
from the current preview and whose `reports` contains a passed report:

```json
{
  "validation_binding": {
    "version": 1,
    "agent_id": "agent-a",
    "primary_head": "<40-character object id or null>",
    "agent_head": "<40-character object id or null>",
    "merge_base": "<40-character object id or null>",
    "diff_oid": "<40-character object id>"
  },
  "reports": [{ "name": "cargo test", "status": "passed", "paths": ["src"] }]
}
```

For `merge preview`, copy `candidate.validation_binding`; for `pr preview`,
copy `preview.candidate.validation_binding`. Any candidate, HEAD, base, or diff
change invalidates that envelope. `--require-validation` also blocks when
validation evidence is missing, only `not_run`, only `skipped`, or failed
without a bound passed report. JSON readiness details distinguish `validation_missing`,
`validation_not_run`, `validation_skipped`, and `validation_failed`, include
related paths when available, and report the next safe operation.

After the exact preview is authority-reviewed and supplied with
`--reviewed-watermark`, `merge apply --validation-command <command>` creates an
independent standalone temporary repository for each command. It materializes
the reviewed base through a private Git directory and controlled object
alternate, applies the agent diff, and runs the command there before applying
anything to the primary worktree. A failed command blocks the apply. A
successful command is also
rejected if it changes the candidate's HEAD, index, tracked files,
non-ignored untracked files, or recursive submodule state. For an initialized
submodule, checking records the `.git` marker identity plus the recursive
repository fingerprint, so ignored build output is outside the comparison. For
an uninitialized submodule, a bounded raw-path fallback detects initialization,
marker removal, or checkout deletion. That fallback fails closed if it exceeds
8,192 entries, 64 MiB total content, or 16 MiB for one file. Candidate capture
uses the same entry, total-content, and single-file limits before it writes new
temporary objects; Git stdin and output are bounded separately and an exceeded
limit fails closed. The tool does not initialize or fetch submodules during this
check. Repository-index fingerprints likewise use a 64 MiB no-follow bounded
read and require a stable real regular file owned by the current user, with one
link and no group/world write permission.

The races addressed by the merge and publication boundary are concrete: a
candidate can change while validation runs, another local process can start a
merge or publication, a branch can move between preview and push, and GitHub can
create a pull request even when the local `gh` process loses its response.
Ambient Git repository, config, trace, filter, and temporary-directory variables
can also redirect an otherwise read-only command. Candidate capture therefore
uses a private Git directory, private index, private object directory, and a
verified alternate to the repository's object database. It does not read the
real repository's local or worktree config, global config, `info/attributes`, or
`info/exclude`; external clean/process filters, external diff drivers, textconv,
hooks, and the `ext` transport are unavailable in that context. Worktree
`.gitattributes` and `.gitignore` still apply when their behavior does not depend
on omitted private config. This deliberately excludes repository-local and
global ignore/attribute rules from candidate meaning; move any review-relevant
rule into the tracked worktree files.

Temporary state uses an owner-only runtime below `/run/user/<uid>` or a `0700`
child of the canonical root-owned sticky temporary directory. This also handles
Darwin's usual `/tmp` symlink by validating its canonical target. Candidate
capture, candidate validation, publication Git, and private `gh` directories
carry a versioned `0600` owner record with PID, process-start identity, Linux
boot identity, creation time, kind, and a name-bound nonce. A persistent,
single-link runtime-root lock serializes bounded scanning, reservation
publication, and normal cleanup without unlinking the lock inode. After a crash,
the next entry reclaims only a dead or PID-reused owner whose record and file
identity still match. Interrupted reservations at each owner-record publication
stage are recognizable under that lock. Corrupt, foreign, symlinked, or
unverifiable entries are retained per directory and counted diagnostically;
they do not authorize deletion or turn one entry into a global scan failure.
The scan and deletion walks have direct-directory, entry, and depth limits.
On Unix, cleanup stays anchored to no-follow directory descriptors and uses
`fstatat`/`unlinkat`, refuses a device transition before descending, and never
follows a symlink or hard link outside the managed directory. Platforms without
that handle-relative cleanup backend refuse private temporary-context creation;
Windows therefore fails closed before creating one rather than relying on a
verify-then-path-delete sequence.
Internal `git` and `gh` commands resolve only through the fixed
`/run/current-system/sw/bin`, `/usr/bin`, or `/bin` entries, then verify the
canonical executable and its ancestors are root-owned and non-writable. An
arbitrary `PATH` entry is never a candidate, including a directly named
immutable Nix store output whose build provenance is not established. User Nix
profiles and Homebrew therefore fail closed at this boundary.

Every merge validation, local Git, network Git, and `gh` child has a finite total
deadline, bounded stdin/output, and required process-tree containment. Success is
accepted only after the runner proves its owned process tree empty. On Linux this
requires a trusted user systemd manager and cgroup v2; Windows uses a Job Object,
but trusted Windows Git/`gh` executable and ACL resolution is not implemented,
so Git-dependent paths still fail closed there. Required containment currently
has no strict Darwin backend, so Git-dependent merge/publication paths fail
closed on Darwin rather than silently using process-group compatibility. These
controls prevent a completed command from leaving a delayed child. They do not
make a trusted validation command an adversarial filesystem sandbox while it is
running.

Safety-sensitive crate-internal direct launches can additionally bind the
entry executable before the systemd start gate opens. That opt-in path records
the source device, inode, mode, length, and SHA-256 digest; authenticates the
bounded launch descriptor against the digest fixed in the transient unit's
argument vector; copies the verified image into a sealed Linux memory file; and
executes the sealed descriptor instead of reopening the source pathname. Script
launches pin and seal both the script and its native shebang interpreter.
Dispatcher shebangs such as `env`/`env -S`, native loader hooks, and common
shell/language startup hooks are refused. Bootstrap requires the currently running
`mars` executable and every path ancestor to be root-owned and non-writable to
the invoking user, so `cargo run`, development outputs, and user-local installs
fail closed for this authority. Ordinary shell and direct commands do not opt in
and retain their existing behavior. This pins the entry images, not their
dynamic-library or language-module dependency closure.

Candidate validation additionally starts from a cleared environment with a fixed
root-owned system `PATH`, private `HOME`, `TMP*`, and XDG directories, and an
empty private global Git config. Shell startup hooks, provider credentials,
proxy/custom-CA routing, SSH-agent state, and ambient user configuration are not
inherited. Captured validation diagnostics are bounded and redact registered
credential, authentication, cookie/session, proxy/CA, and shell-startup values
before they enter a validation report.

Merge apply with the required reviewed preview evidence and PR publication share
a kernel-managed advisory lock on the stable repo-common file
`.git/maco/state/repository-mutation.lock`. The file is not deleted when the
operation finishes; closing or crashing the process releases the kernel lock.
Its typed owner record contains the operation, PID, process-start identity when
available, nonce, and creation time for diagnostics. The owner record does not
decide whether the lock is live. A locked malformed record is refused, while an
unlocked stale record is replaced by the next lock holder.

Validation evidence remains bound to the exact candidate snapshot described
above. Git and GitHub publication use a unique OID-derived remote ref and push
the reviewed lowercase object ID with a create-only lease. External publication
accepts only a bounded, canonical `https://host/repository/path(.git)` origin;
GitHub identities and selectors are stored and checked as exact canonical
`host/owner/repository` values.
HTTP, SSH, SCP, Git helpers, URL userinfo, query/fragment credentials, escapes,
and relative paths are refused. Local and `file://` bare remotes also fail
closed: a concurrent same-UID process could otherwise alter the remote config
during `receive-pack`, after preflight but before a hook or helper decision.

Network Git runs against a private bare context. The real repo-common
`maco/state`, primary/source worktrees, repo-common object database, and sibling
runtimes are masked. An observation-only `ls-remote` context has an empty object
database. Before a push, trusted offline code walks the exact reachable closure
of the reviewed commit and copies only those commit, tree, and blob objects into
the private object database. The walk has object-count, aggregate-byte, commit-
and tree-depth bounds; rejects self/duplicate parents and commit cycles; and
does not traverse gitlinks into another repository. The private database is
rewalked and enumerated to prove that it contains the same closure, no extra
object, and no Git/http alternate before it is exposed read-only to the network
child. Source stores containing Git/http alternates, promisor metadata, or
partial-clone configuration are refused before materialization. The child receives a
cleared, exact environment and a fixed trusted `git`; proxy, custom CA, askpass,
credential helpers, tracing, HOME, SSH-agent, and ambient Git config inputs are
absent. On Linux the effective unit must prove `PrivateNetwork=no`, exactly
`AF_INET AF_INET6`, bounded resources, exact mounts, and masked same-user IPC
sockets. Other platforms fail closed until an equivalent verified backend
exists.

HTTPS authentication is token-only. `github.com` accepts no explicit port or
canonical `:443` (which is normalized away), and accepts `GH_TOKEN` or
`GITHUB_TOKEN`. Any enterprise authority, including a non-default port or a
localhost/private endpoint, must first be explicitly allowlisted by an exact
canonical `GH_HOST` or `GITHUB_HOST` value; an unapproved authority is rejected
before any token variable is read. An approved enterprise authority accepts
`GH_ENTERPRISE_TOKEN` or `GITHUB_ENTERPRISE_TOKEN`. If both permitted host or
token variables are present they must be identical. The token is never placed
in argv, the child environment, reports, or journals. A private 0600 config binds `Authorization: Basic
base64("x-access-token:" + token)` to the exact canonical repository URL,
requires TLS verification, disables redirects, proxies, askpass, and credential
helpers, and is rebound read-only. Its path/open-file identity, owner, mode,
single-link count, bounded exact bytes, and containing runtime identity are
checked immediately before and after every command. Raw and encoded token forms
are redacted from bounded output. On normal success and ordinary error returns,
config erasure is an explicit fallible step: the same inode is overwritten,
synced, reread as zero bytes, and only then is the private runtime closed; token
and remote-binding scratch buffers are also cleared before release. A process
crash cannot promise memory or file overwriting, so any residue remains in an
owner-only runtime with a PID/process-start/boot-bound owner record and is
handled by the bounded dead-owner scavenger on the next private-runtime entry.

GitHub publication requires an explicit expected creator login in
`GH_EXPECTED_AUTHOR` or `GITHUB_EXPECTED_AUTHOR` before token selection; bot
logins such as `release-bot[bot]` are accepted when named exactly. Each
source-backed external effect derives a stable SHA-256 identity from its effect
transport provider (`git` or `github`), source provider, exact host-qualified
repository, source action revision, and operation; source-less
effects additionally bind their exact target and payload. The PR branch and
hidden version-2 `maco-external-effect` marker are deterministically derived
from that identity;
run IDs, agent IDs, attempts, and random values do not affect them. Publication
observes the remote head and exact base OIDs before PR creation, reads the
resulting PR with `gh pr view`, and requires exact title, marker-bound body,
creator login, `headRefOid`, `baseRefOid`, head/base branch, same head-repository
owner/name, `isCrossRepository=false`, open state, and draft/ready value before persisting
any PR receipt fields or advancing the receipt phase. A PR already present for
the unique branch before this transaction records a create attempt is treated
as a front-run and rejected. After a recorded create attempt, crash/lost-response
reconciliation adopts only a receipt satisfying the same hidden marker and all
of those provenance fields.
The HTTPS origin is also parsed into a bound host/owner/repository identity.
Every `gh pr` and `gh issue` call receives that explicit host-qualified
`--repo`;
`gh` receives a private 0600 `hosts.yml` and an explicit environment allowlist
containing only OS/locale essentials, fixed PATH, `GH_CONFIG_DIR`, and disabled
prompts; token variables are not inherited. HOME, Git config, proxy, custom CA,
ambient repository, debug, pager, and forced-TTY routing are absent. Its current
directory is that private config runtime, while repo state and source/primary
worktrees are masked. Config identity and bytes are rechecked around every
allowlisted PR/issue subcommand. The receipt URL must identify the same bound
repository and exact PR or issue number.
Publication observes the remote head and base again after that receipt. A
mismatch is reported as blocked rather than published.

Git pushes, GitHub PRs, GitHub issues, and inbox source comments use an
authenticated repository-local effect WAL with `planned`, `started`,
`observed`, and `completed` phases. `started` is durable immediately before the
provider call. Recovery from `started` performs lookup only and proceeds only
for exactly one marker-bound receipt; zero, multiple, or failed lookups require
manual reconciliation and never resend. `observed` and `completed` receipts are
re-fetched and checked against the exact repository, object ID, URL, operation,
marker, target, payload, and provider-specific provenance; source-backed effects
also bind the source provider, canonical host, repository selector, and source
action revision separately from the effect transport. A deleted, closed, or
mutated remote object therefore blocks without another provider call.
Immediately before a new effect, the complete source freshness snapshot must
still match. After a source comment changes volatile `updatedAt`, recovery uses
the stable action revision so the comment can be adopted without weakening
title/body/label/head/base checks. Comment discovery reads every bounded REST
page and then exact-views each marker candidate; truncation or bounds failure is
fail closed.

The effect WAL bounds each record and enforces finite namespace-wide logical
store, root-entry, and retained-journal quotas. It deliberately performs no
automatic garbage collection or retry of exactly-once effects. Reaching
capacity fails closed. Any operator-managed archival or recovery must preserve
the authenticated receipt evidence; deleting that evidence can forfeit the
exactly-once guarantee.

The new path does not create plaintext records under
`.git/maco/state/publication-transactions/`. If any legacy plaintext publication
journal entry exists, publication stops with an explicit signed-migration
requirement and neither adopts, signs, overwrites, nor deletes it. This is an
intentional seam for a future migration command. The JSON
`publication_receipt` remains a public summary of the verified remote result;
the authenticated effect WAL is the recovery authority.

These checks do not make Git hosting operations globally atomic. Another actor
can still move or delete a remote object after a completed re-verification. A
later run detects that change and blocks rather than recreating the effect. The
repo-common lock coordinates this tool's local operations only, and journal
durability still depends on the underlying filesystem. Managed paths reject
pre-existing symlinks (and Windows reparse points), but path-based checks do not
claim protection from a hostile same-user process replacing components during
the check; this boundary coordinates non-adversarial concurrent local actors.
Even with the required reviewed preview evidence,
`merge apply --reviewed-watermark <unchanged-preview.json>` does not run project
checks after a successful primary apply, so release managers should run final
verification after accepting changes. With `--json`, a blocked apply emits a
machine-readable report with readiness blockers, blocker details, and related
paths before exiting with an error.

Preview and publish agent worktree changes as a pull request:

```bash
cargo run -- pr preview agent-a --repo . --claim README.md --json
cargo run -- pr preview agent-a --repo . --claim README.md --require-validation --validation-report validation.json --json
cargo run -- pr publish agent-a --repo . --claim README.md --forge fake --json
cargo run -- pr publish agent-a --repo . --claim README.md --forge fake --require-validation --validation-report validation.json --json
cargo run -- pr publish agent-a --repo . --claim README.md --forge github --ready --json
cargo run -- pr preview --from-branch task/docs --repo . --json
cargo run -- pr publish --from-branch task/docs --repo . --forge fake --require-validation --validation-report validation.json --json
cargo run -- pr publish --from-branch task/docs --squash-onto main --exclude .agents --repo . --forge fake --json
```

`mars pr preview` uses the same merge-preview gates as `merge apply` and never
pushes or creates a pull request.
`mars pr publish --forge fake|github` refuses dirty-primary, stale-base,
unclaimed-edit, validation, and apply-check blockers.
`mars pr preview|publish --from-branch <task-branch>` uses the same gates for a
committed primary task branch instead of a managed agent worktree. When
`--claim` is omitted in branch mode, all changed paths in the branch candidate
are treated as the reviewed publication scope; pass `--claim` to keep the
unclaimed-edit gate narrow.

An existing same-repository GitHub PR can instead receive an explicit update
from a committed task branch. This path does not run from Inbox, create another
PR, merge, or post a comment. The task branch commit `C` must descend from the
exact observed PR head `B`; the primary checkout may be at a different commit.
Candidates changing private `.agents` or `.agent` context, managed-worktree
stores, or repository runtime paths anywhere in their new commit history are
refused because this command updates the remote branch without an exclusion step.
Place a version-1 operator grant in an owned, non-symlink regular file outside
the repository (Unix only). Its complete JSON shape is:

```json
{
  "version": 1,
  "repository": {
    "provider_id": "github",
    "canonical_locator": "github.com/owner/repo",
    "provider_repository_id": {
      "provider_id": "github",
      "kind": "repository",
      "stable_id": "node:sha256:<sha256 of raw repository node_id>"
    }
  },
  "pull_request_number": 123,
  "pull_request_id": {
    "provider_id": "github",
    "kind": "item",
    "stable_id": "node:sha256:<sha256 of raw PR node_id>"
  },
  "head_ref": "refs/heads/original-pr-branch",
  "expected_head_oid": "<40-character lowercase B>",
  "base_ref": "refs/heads/main",
  "expected_base_oid": "<40-character lowercase observed base>",
  "candidate_oid": "<40-character lowercase C>",
  "approved_actor_id": {
    "provider_id": "github",
    "kind": "actor",
    "stable_id": "node:sha256:<sha256 of raw user node_id>"
  },
  "approved_actor_login": "approved-login"
}
```

The `node:sha256:` values are the lowercase SHA-256 of the **raw GitHub node
ID bytes**, not the node ID itself or a Git commit ID. Obtain the repository,
PR, and authenticated user `node_id` fields through independently authorized
GitHub observation; the grant must not be generated from child plans or Inbox
feedback. The operator also pins `agentFiles.approvedGitHubLogin` in the
repository's Git config, and the authenticated account must match both pins.
Supply current base/head refs and OIDs from that same PR. The grant is exact
per candidate and per invocation; changing it requires a fresh preview and
validation.

```text
mars pr preview-update --repo . --from-branch task/fix --grant-file /private/pr-update.json --json
mars pr update-existing --repo . --from-branch task/fix --grant-file /private/pr-update.json --validation-report /private/validation.json --json
```

`preview-update` is local and read-only. Copy its
`candidate_validation_binding` into the validation envelope's
`validation_binding` field, with at least one independently passed report in
`reports` as shown above. `update-existing` rechecks that exact B-to-C binding,
the full grant bytes, canonical origin, approved actor, PR/node/ref/base/head,
and remote ref before an authenticated write-ahead record permits one
nonempty-old-OID compare-and-swap push. It reports success only after both the
same PR and remote ref independently read back at `C`. A lost response or crash
is reconciled from the authenticated record; an ambiguous started update never
blindly retries the push. A changed PR, ref, actor, base, or remote head is a
refusal requiring a new operator decision. A corrected explicit grant or
validation can follow a pre-start refusal while every earlier authenticated
effect remains Planned; any earlier Started effect at the same original head
must first reconcile its exact plan and cannot be replaced by a new plan.

`--squash-onto <base>` builds a deterministic import commit whose parent is the
named local base branch and whose tree is the task branch snapshot, so PR
publication works even when the task branch and base branch have disjoint
history. `--exclude <path>` removes repository-local agent context from that
published snapshot. Publication refuses with an `excluded_reference` blocker if
the remaining tree still refers to an excluded path, for example from
`Cargo.toml` or a Rust `mod` declaration.

With `--require-validation`, use this exact two-stage workflow:

1. Commit the candidate in the agent worktree and leave it clean.
2. Run `mars pr preview ... --json` and validate that exact committed snapshot.
3. Copy `preview.candidate.validation_binding` verbatim into the envelope shown
   above and add the passed validation report.
4. Run `mars pr publish ... --require-validation --validation-report <envelope>`.

Required worktree publication never creates an internal commit, because doing so
would change the binding after review. A dirty required worktree candidate is
blocked with the commit -> preview -> validate -> publish recovery sequence.
Branch `--squash-onto` and `--exclude` previews build the same deterministic
import commit that publish will recheck, so the validation binding remains
stable across the two-stage flow. Without `--require-validation`, publish may
commit safe uncommitted changes in the agent worktree only, but it re-previews
the clean commit and checks it again immediately before external publication.
The fake forge returns deterministic
`fake://pr/...` URLs and never uses the network. GitHub publication runs only
when `--forge github` is passed and shells out to local `git` and `gh` using the
transaction and verification sequence above.

Preview and create issues:

```bash
cargo run -- issue preview --title "Bug title" --body "API_TOKEN=secret" --json
cargo run -- issue preview --title "Bug title" --body-file issue.md --forge github --json
cargo run -- issue create --title "Bug title" --body-file issue.md --label bug --forge fake --json
cargo run -- issue create --title "Bug title" --body-file issue.md --label bug --forge github --json
```

`mars issue preview` redacts secret-looking body assignments and reports
`created=false`. `mars issue create --forge fake|github` uses the deterministic
local-only fake forge or, with explicit `--forge github`, shells out to
`gh issue create` through the same contained, allowlisted process boundary.
Issue triage is intentionally minimal: title, body, and labels. Unlike PR
publication, issue creation does not yet have a write-ahead receipt or retry
reconciliation protocol; if the remote creates an issue but the response is
lost, an operator retry can duplicate it. Treat an ambiguous issue-create result
as a manual reconciliation point.

Beta feedback:

```bash
cargo run -- feedback --run-id <ID> --repo . --forge fake --dry-run --json
cargo run -- feedback --run-id <ID> --repo . --forge fake --json
cargo run -- feedback --run-id <ID> --repo . --forge github --json
```

`mars feedback` reads that run's finished `supervisor-final.json` and
the gate or finding records it references. A succeeded run returns
`created=false` with reason `run_succeeded`. An unfinished run is refused. A
failed or refused run builds a neutral defect record with Summary, Expected
behavior, Actual behavior, Reproduction, Evidence, and Impact. The record names
the failing gate or stage, the finding kind and sanitized finding line, the package
version and source revision, the plan shape (roles, runtimes, models, and
efforts), usage totals, and report paths relative to the repository. Free text is
filtered before truncation: known process identities and sensitive-key line tails
are withheld, and only short ASCII words/identifiers, small numbers, and relative
source locations survive. Other tokens become `<redacted>`. Trusted run fields
are rendered separately; diagnostic text cannot impersonate them. A final
residual check refuses unsafe output, and previews and published bodies use the
same bytes. An unlabeled short private word that fits an allowed diagnostic shape
cannot be distinguished from ordinary prose. The body ends with a hidden
`<!-- maco-feedback:<fingerprint> -->` marker. An open issue that already
contains that marker is returned with `created=false` and reason `duplicate`.
A new issue uses the label `beta-feedback` through the same issue-create path.
`--forge fake` searches `.mars/feedback/fake-open-issues.json` when that file
exists and otherwise creates a deterministic local URL. `--dry-run` prints the
redacted title, body, and fingerprint and does not contact a forge. `--forge
github` searches and creates through the same contained, allowlisted `gh`
boundary as `mars issue create`.

Inspect and refresh live work claims:

```bash
cargo run -- live status --repo . --json
cargo run -- live validate --repo . --json
cargo run -- live apply ../claim-drafts/claim-id.md --repo . --by owner-id --json
cargo run -- live heartbeat claim-id --repo . --by owner-id --json
cargo run -- live release claim-id --repo . --by owner-id --status done --reason "claim completed" --json
cargo run -- live override-release claim-id --repo . --by project-owner --reason "stale claim owner unavailable" --json
```

`mars live status` reports each claim's owner, status, owned files, lock state,
and liveness. `active` and `blocked` claims are treated as locks. A claim is
stale when its heartbeat, updated timestamp, or date fallback is older than its
configured stale-after window. `mars live validate` reports missing or malformed
claim fields. The existing claim directory is bound without changing its
permissions. It accepts at most 256 entries: canonical `.md` claim files plus
the optional `CLAIM_TEMPLATE.md` and empty `.mars-live-claims.lock` control
files. Every entry is read without following links, with a 64 KiB per-file
limit, strict UTF-8 and bounded filename, line, field, timestamp, owner, path,
and item-count grammar. Links, hard links, special files, nested directories,
unsupported extras, and any invalid claim make the board fail closed.
All reads and mutations hold the same stable board lock and compare the sorted
entry names plus each entry's identity and bytes before accepting a snapshot.
Component-aware ancestor/equality overlap between `active` or `blocked` owned
paths is a board validation error. Canonical crash residue from the atomic
claim writer is scavenged under that lock; unknown or malformed residue is
left in place and refused for manual inspection.

Supported owner mutation flows are `apply`, `heartbeat`, and `release`.
`apply` is create-only: an existing claim ID is always refused, including after
that claim reaches a terminal state. Change scope by releasing or handing off
the prior claim, then submit a new claim ID. A draft must describe a fresh
`active` initial generation with one matching Claim header and Claim ID, an
owner exactly matching `--by`, equal canonical UTC `Created`, `Updated`, and
`Heartbeat` values no more than five minutes old, and no pre-existing audit
log. Old, future, terminal-state, and audit-replay drafts fail closed.

The draft parent and leaf are bounded and opened through a no-follow parent
descriptor. Their identity and content are rebound to the same observation as
the claim board; drafts inside or aliasing the board, hard links to board
entries, and ancestor-link replacement are refused. The proposed whole board
must remain valid and free of active path overlap. `heartbeat` is limited to
`active` or `blocked` claims and requires `--by` to exactly match the recorded
owner. `override-release` is also limited to those states and requires a claim
that is provably stale; a fresh, future-dated, or otherwise unknown liveness
result is refused. Its required `--by` value is an audited actor label, not an
authentication credential, and `--reason` is bounded and rejects
control-character injection. `release` requires the exact recorded owner and
moves the claim to `done` or `handoff`; `override-release` is the audited
stale-claim administrative exception.

Supported API operations coordinate through the stable board lock. On Linux,
create uses `renameat2(RENAME_NOREPLACE)` and existing-claim mutations prefer
an exchange CAS that checks the exchanged old inode and bytes and rolls back a
refused generation. Filesystems that specifically report exchange as
unsupported use a recoverable no-replace transaction instead: the old and new
identities, content digests, and unchanged whole-board generation are bound into
an old-generation residue, and the next lock-held board open rolls back or
finalizes only an exact known crash state. Other exchange failures remain
fail-closed. Direct edits below `.agents/live/claims/` are unsupported: the lock
and CAS narrow cooperating API races, but do not claim complete exclusion or
detection of a non-cooperating same-UID process holding and editing a file
descriptor across the operation. Audit growth is compacted into a bounded
digest entry, and heartbeat writes reserve release headroom. Mutation timestamps
always use the process's real system clock and refuse future/rollback heartbeat
generations; public `--now` injection is available only for the observational
`status` and `validate` commands.

Preview the local LLM boundary without credentials or network access:

```bash
cargo run -- llm providers --json
cargo run -- llm prompt-preview task.md --agent-id agent-a --path crates/mars/src/lib.rs --repo . --json
```

Run a deterministic local fake-provider proposal in an isolated worktree:

```json
{
  "summary": "update README",
  "commands": [
    {
      "command": "printf '# Updated\\n' > README.md",
      "working_directory": null,
      "purpose": "implement"
    }
  ],
  "patches": [],
  "notes": []
}
```

```bash
cargo run -- agent run task.md --agent-id agent-a --path README.md --fake-proposal proposal.json --validation "cargo test" --repo . --json
```

The retained agent runner accepts only the local `fake` provider and executes
in an isolated managed worktree after deriving the capability-bound
repository-cleanliness input. Other provider names are refused. It renders
the same provider-neutral prompt boundary used by `llm prompt-preview`.
Provider-proposed shell commands are disabled by default: the command above
reports a refusal for the proposed `printf` command and tells you to rerun with
`--allow-provider-commands` if you trust the proposal. Patch-only fake proposals
can run without that opt-in. When command execution is explicitly allowed,
the retained agent runner applies fake-provider proposed patches and commands inside the
agent worktree, runs provider-proposed and CLI-supplied validation commands,
collects a merge candidate and preview, reports path-boundary violations, and
releases durable claims unless `--keep-claims` is supplied. Real network
providers remain unconfigured by default.

```bash
cargo run -- agent run task.md --agent-id agent-a --path README.md --fake-proposal proposal.json --allow-provider-commands --validation "cargo test" --repo . --json
```

Run an opt-in supervisor-of-orchestrators plan:

```markdown
# goal.md

- Update the README examples.
- Update `crates/mars/src/cli.rs` and the `PlanSuperviseArgs` contract.
- Add focused coverage in `crates/mars/tests/supervise_cli.rs`.
```

```json
{
  "version": 1,
  "task": "coordinate README and Rust follow-up work",
  "max_depth": 2,
  "max_child_assignments": 2,
  "max_child_retries": 0,
  "child_timeout_seconds": 600,
  "assignments": [
    {
      "id": "docs-child",
      "phase": "execution",
      "assigned_paths": ["README.md"],
      "worker_assignments": [
        {
          "id": "docs-worker",
          "assigned_paths": ["README.md"]
        }
      ]
    },
    {
      "id": "rust-child",
      "phase": "execution",
      "assigned_paths": ["crates/mars/src/lib.rs"],
      "semantic_symbols": ["WorktreeManager"],
      "worker_assignments": [
        {
          "id": "rust-worker",
          "assigned_paths": ["crates/mars/src/lib.rs"],
          "semantic_symbols": ["WorktreeManager"]
        }
      ]
    }
  ]
}
```

```bash
# Explicitly decompose a high-level goal/spec:
cargo run -- plan --from-goal goal.md --repo . --json
# Preserve the positional form for either plain-text tasks or authored JSON plans:
cargo run -- plan supervisor-plan.json --repo . --json
# Selects the default Codex runtime and uses native workspace-write in managed worktrees:
cargo run -- run supervisor-plan.json --repo . --run-id supervise-demo \
  --codex-bin codex \
  --quota-config config/operator-quota.json \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-runtime-root-id runtime --json
# Operator role-category override recorded as selection_source=operator_override:
cargo run -- run supervisor-plan.json --repo . --run-id supervise-role \
  --runtime fake --role-category non_delegating_terminal_worker \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-runtime-root-id runtime --json
# Decompose the goal and execute that same validated plan through the live gates:
cargo run -- run --from-goal goal.md --repo . \
  --run-id supervise-goal-demo --runtime codex --codex-bin codex \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-runtime-root-id runtime --json
# Explicit serial opt-out:
cargo run -- run supervisor-plan.json --repo . --run-id supervise-serial \
  --codex-bin codex --max-concurrent-children 1 \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-runtime-root-id runtime --json
cargo run -- status supervise-demo --repo . --json
cargo run -- collect supervise-demo --repo . --json
cargo run -- artifacts latest --repo . --json
```

Machine consumers of `collect` should resolve the exact Draft
2020-12 contract from its `schema` field. Version 1 currently identifies
`schemas/supervisor-collect-report-v1.schema.json`; the newly finalized report
contract remains `schemas/supervisor-final-report-v1.schema.json`. Both tracked
supervisor contracts are compared as complete JSON values against the Rust
generator, and the final-report contract denies unknown properties recursively
through command, gate, follow-up, traceability, breaker, review-report, claim,
and semantic-intent records.

`plan <TASK_FILE>` accepts an authored JSON supervisor plan or a plain-text task
specification. `run <SUPERVISOR_PLAN>` requires a JSON supervisor plan.
Both commands also accept `--from-goal <FILE>` instead of a positional file.
This option treats the bounded UTF-8 file as a high-level goal or specification,
even if its contents are valid JSON.

`run` accepts optional `--role-category`. Omitted
keeps automatic selection derived from the plan role. When set, the CLI stamps
every assignment and nested `worker_assignments` entry with that category and
`selection_source=operator_override` before launch. Accepted values are
`delegating_coordinator`, `non_delegating_terminal_worker`,
`read_only_researcher`, and `read_only_review_auditor` (hyphen aliases are
accepted). Unknown names fail at argument parsing, before repository access.
Resume of an existing supervised run refuses `--role-category`; the frozen
categories from the original launch remain in force. The override does not
bypass role-authority admission: a weak-model coordinator remains a typed
refusal.

`run` persists launch preflight evidence under
`preflight/` (git status, repository map, sync status, and in-process runtime
probe outcomes, each with an explicit success/failure marker). It also appends
an operator heartbeat ledger at `liveness/heartbeat.jsonl` and writes
`SUMMARY.md` at finalization. A second launch targeting the same repository
refuses while another live supervise or autopilot process is still registered;
stale leftover records are reported without blocking. `--force-live-run` is
launch-only and does not authorize killing, interrupting, reverting, or
discarding another run.

### Explicit bounded primary-worktree target

Managed child worktrees remain the default. An authored plan can opt one
assignment into the existing primary checkout only by declaring an exact-file
scope and the operator separately passing `--allow-primary-worktree`:

```json
{
  "version": 1,
  "task": "update one local deployment file",
  "max_child_retries": 0,
  "max_gate_corrections": 0,
  "execution_target": {
    "kind": "primary_worktree",
    "claim_paths": ["local/deploy.txt"]
  },
  "assignments": [
    {
      "id": "local-deploy",
      "phase": "execution",
      "assigned_paths": ["local/deploy.txt"],
      "worker_assignments": []
    }
  ]
}
```

```bash
cargo run -- run primary-plan.json --repo . \
  --run-id bounded-primary-deploy --allow-primary-worktree \
  --codex-bin codex \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-runtime-root-id runtime --json
```

The declaration and flag are a double opt-in; either one without the other is
refused before run artifacts or claims are created. This deliberately small
mode accepts one assignment, 1-16 disjoint exact files below a top-level
directory, an aggregate snapshot of at most 1 MiB, and an exact match between
`claim_paths` and `assigned_paths`. It rejects `.` and top-level scopes,
directories, symlinks, missing parent directories, `.git` overlap, retries,
gate corrections, generated follow-ups, evidence-only re-audit, licensed
breakage, and decomposition evidence.

The supervisor acquires the ordinary durable path claim before checking the
scope and holds it through child execution and parent audit. Git-visible dirty
state in a declared file is refused even with `--allow-dirty-primary`; an
existing ignored/local-only file is permitted only after its exact bytes and
mode are captured as the baseline. During and after the run, changes to HEAD,
the index, or any path outside the exact declared files fail integrity gates.
Claims are released on success and failure. Supervisor-owned findings in both
the child report and final report state `primary_worktree` intent and list the
declared scope, and accepted changes already reside in the primary checkout—no
managed-worktree merge step exists.

This opt-in does not relax the existing external-Codex containment,
machine-global retention, primary-target pre-action review, or acceptance
gates. In particular, the primary-writable coverage gate still refuses release
when no universal blocking callback exists; managed-worktree native
workspace-write admission does not authorize this mode. The fake runtime does
not execute a primary-worktree target.

Goal/spec planning fragments the source and emits one nested subtree per
disjoint workstream: a depth-2 read-only planning root followed by a depth-3
execution child with a real `parent_assignment_id`. Generated execution children
are direct, non-delegating MARS `Worker` assignments with no nested
`worker_assignments`; the MARS parent schedules them through the existing terminal
worker execution and review path. Every normalized assignment
carries a required typed `phase`; schedule identity and flattened index are
validated before that authority is consumed at launch. Every recursive
assignment must declare `planning` or `execution`. Omitted, mixed
present/absent, null, and unknown phases are rejected rather than inheriting
writable execution authority. The execution child keeps
the proposed `assigned_paths` and any parser-backed Rust
`semantic_symbols` and `semantic_modules`. These are proposed path claims and
semantic intents; `run` still acquires and enforces the authoritative
runtime claims. Fragments whose scopes overlap are coalesced, and the complete
proposal is checked for cross-subtree path, module, and symbol disjointness
before the validated plan is emitted or any child can launch.

Exact Rust symbol matches take precedence over broader module-file and module
declaration matches. This keeps a shared module root or other large declaration
file from transitively coalescing otherwise independent implementation files.
Assignments that genuinely edit different symbols in the same file still
coalesce: writable ownership and merge validation are file-granular, so
sub-file ownership would not be a sound concurrency boundary. Authored plans
that set `max_child_assignments` to `1` while one assignment contains multiple
independent path or worker scopes emit a
`planning_width_pinned_to_one` validation warning; the structured warning is
also available from the planning API for run-report telemetry.

Library callers may opt into provider-backed proposal through
`propose_task_decomposition_with_optional_provider`. With no provider, that API
uses the same deterministic heuristic planner described above. With a provider,
the response must be a recursive `ProviderRecursiveTaskPlan` (or a flat
`ProviderTaskPlan`, accepted as a forest of leaves) JSON object in the existing
provider-neutral `WorkProposal.summary`; commands and patches are rejected.
Deterministic validation is authoritative: inventoried file paths, fragment
coverage, depth/width bounds, exact internal-node fragment unions, concurrent
branch disjointness, and completed-scope protection are checked before a
proposal is accepted. A `TaskPlanningSession` can feed completed/failed
assignments, coverage gaps, and bounded notes into at most two provider re-plan
attempts. Invalid responses and failed provider calls count against that cap.
Validated sessions lower through
`supervisor_plan_from_task_planning_session` and can be bound to one future
authenticated supervise run for feedback re-planning. Internal provider tree nodes
remain read-only planning assignments; provider leaves become direct terminal
`Worker` assignments with their original scope and schedule identity. Explicit
user-authored plans retain their declared roles and nested workers. The local
`FakeProvider` exercises this boundary; no network provider is configured or selected by
supervise, so the CLI remains heuristic/offline by default.

The emitted document is directly usable as a supervisor plan and preserves
lowering traceability through top-level `spec_fragment_ids`, per-assignment
`spec_fragment_ids`, and `assignment_schedule`. Unmatched fragments appear as
`coverage_gaps` instead of disappearing. After execution, the final report's
`assignment_traceability` connects those fragments and assignments to produced
changed paths and candidate diff bindings; missing reports, no-change results,
and missing diff bindings add runtime coverage gaps.

Depth is plan data. Authored plans may use recursive `child_assignments` up to
their configured `max_depth` (currently 2 through 32), and normalization records
each assignment's `parent_assignment_id`, depth, and flattened index. The
scheduler validates that graph in parent-before-child order and admits a
descendant only after its parent has produced an accepted successful outcome
and released its assignment resources. A failed parent suppresses its
descendants transitively without stopping unrelated roots. Every node that is
actually admitted follows the ordinary assignment path: managed worktree
creation, path claims, semantic coordination, hierarchy-parented journal
events, child and worker reports, candidate inspection and binding,
review-auditor evidence, traceability, resource release, and final acceptance.
Admission uses validated assignment ids and parent links rather than generated
name suffixes or a fixed tree depth, leaving the schedule representation
available for future runtime-appended nodes.

Zero-work plans fail closed. Goal/spec input with no repository path, Rust
module, or Rust symbol match returns an actionable error asking for a concrete
scope. The older Issue #14 description's claim that `supervise run` silently
succeeded with an empty assignment list was already stale before this CLI
surface: supervisor plan validation already rejected an empty `assignments`
array. The run path continues to use that library validation and does not
reimplement a second empty-plan check.

`mars run <plan.json>` uses the first assignment's runtime when `--runtime`
is omitted and defaults to Codex if that assignment has no runtime. A fresh
`mars run --from-goal <file>` uses account-bound selection when `--runtime` is
omitted. A bare instruction injects Codex unless it supplies a runtime
override. Writable production execution requires a verified managed child
worktree. The file-entry path
acquires the repository-cleanliness capability used to create that worktree,
claims each assignment's paths, records semantic coordination metadata when the
plan requests it, and writes structured logs and reports under the run
directory. Managed-worktree Codex uses native workspace-write execution under
the outer confinement boundary; the Issue 28 universal-review coverage gate
remains mandatory for a writable primary-checkout target. The in-process Fake
runtime executes the same depth, claim, journal, review-lens, economics, KPI,
and final primary-integrity gates without launching an external executable;
its successful output is always non-publishable.
Child/model final-message bytes are confined to `incoming/`; normalized child
reports and `supervisor-final.json` are parent-owned under `reports/`. A live
external child requires two distinct writable artifact capabilities in both the
outer and native sandboxes: the descriptor-held incoming report/journal root,
and the private final-message staging root beneath the reviewed machine-global
runtime root. Neither is source-workspace authority. Release must fail closed
unless both exact capabilities are verified; the parent retains descriptors
for bounded reads and atomic final writes.
The full local report schemas remain the authoritative acceptance gate. Codex
receives a derived, provider-compatible output schema that omits unsupported
conditional keywords and supervisor-owned authority fields, including the
review-lens aggregate. The parent still validates every collected final message
against the full local contract and computes its own review evidence before
acceptance.
For supervisor-managed authored Workers, the fresh final parent uses a version-2
continuation envelope. Its `turn` has `outcome="final_report"`, the parent's
`report`, and `worker_report_refs`: one `{assignment_id, capture_sha256}` entry
per Worker in authored order. The prompt supplies these references and the held
Worker results for technical review. `capture_sha256` hashes the exact captured
final-message bytes, including whitespace, rather than reserialized report JSON.
The parent must omit `report.worker_reports`; both generated continuation output
schemas exclude that payload. Wrong digests, missing, extra, duplicate or
reordered references, and parent-supplied Worker payloads refuse collection.
The supervisor verifies references against its descriptor-held authenticated
captures and fills `worker_reports` before the existing full report, journal,
worktree, candidate, and independent review checks. Normalized reports and final
reports still contain the complete Worker evidence, including long command output.

This contract applies to isolated siblings and the serial shared-worktree managed
continuation. Serial execution keeps its authenticated frozen request order;
final references and filled reports use authored order. Direct terminal Worker
and unmanaged child-report contracts remain unchanged. Existing stored plans
need no migration. Resume reads authenticated normalized checkpoints/final reports
and only finalizes artifacts; it never replays raw parent responses or relaunches
an interrupted continuation. Unsupported or uncertain lifecycle states still
refuse resume. A version-1 echo envelope presented to live continuation collection
is explicitly refused: reconcile the old attempt and start a new run. Historical
normalized reports and evidence-only re-audits retain their existing format.
The continuation payload and prompt byte ceilings are unchanged.

Worker prompts also include a structured execution journal path under
`incoming/worker-journals/<worker-id>.jsonl`. Terminal workers append JSONL
records with `command`, `cwd`, `start_timestamp`, `end_timestamp`, and
`changed_paths`; the supervisor imports them into
`logs/workers/<child-id>/<worker-id>.jsonl` and rejects material mismatches
against WorkerReport evidence, assigned paths, or the supervisor-inspected Git
diff.
Each Codex CLI child orchestrator is instructed to read `AGENTS.md` and
project-local `.agents` guidance before acting. The generated prompt contract is
user-directed root O2 -> autonomous O2 supervisor -> O1 child orchestrator ->
terminal worker/researcher/review-auditor. Human-invoked agents are treated as
the user-directed root O2: they are out-of-band supervisors, can launch several
bounded autonomous O2 supervisors, and are not counted against autonomous
`task_depth`. Workers, researchers, and review auditors are terminal. Workers
must attest `no_further_delegation=true` in their WorkerReport, and review
auditors must attest it in their AuditorReport. Embedded worker prompt
templates begin with `ROLE: TERMINAL_WORKER`; embedded review auditor prompt
templates begin with `ROLE: REVIEW_AUDITOR`; both must be passed to terminal
sessions without preamble. Native SubAgent launches are prohibited across all
roles; O1 child orchestrators and terminal roles must not use native SubAgent
sessions, `spawn_agent`, raw provider CLIs, or nested MARS launches. Durable roles use canonical
role names only; runtime labels belong in the runtime bridge and `AGENT_LABEL`,
never in `ROLE`. O1 child orchestrators must not spawn peer O2 supervisors;
when they discover newly large cross-cutting problems, they report peer-O2
escalation candidates upward in their structured report instead of taking those
scopes over. The user-root O2 or an autonomous O2 durable queue may then launch
bounded peer O2 supervisors as separate MARS/Codex CLI subprocess scopes.

Long-running O2 supervision is durable run state, not one expanding LLM context.
Autonomous O2 runs carry context through `STATE.tsv`, `HEARTBEAT.tsv`,
`queue.tsv`, `NEXT_O2_TASKS.tsv`, task prompts, captured final messages,
event streams, and `SUMMARY.md` under `.mars/o2-autopilot/runs/<run-id>/`.

O1/O2 subprocess orchestration uses MARS's verified outer process-tree and
side-effect boundary plus verified systemd cgroup ownership evidence and the
fixed `mars_external_codex` inner permission profile. Goals and multi-agent
features are enabled only for the supervisor role; inner model-generated
network access remains disabled. Nested O2/O1 subprocess chains must go through
the same validated MARS launch path instead of invoking a raw Codex process or
selecting a broader sandbox mode. Within that boundary, an O1 assigned a
managed child worktree uses native workspace-write and never launches the
supplied terminal worker templates itself; only MARS launches authored
Workers, on its managed parent route. It does not
switch to app-server merely because an optional duplex reviewer is present.
Before each such writable launch, the parent revalidates the managed disposable
worktree binding, the exact authenticated held-claim token and paths, and the
runtime's verified native side-effect confinement together. A successful
decision is persisted as strict, parent-owned private evidence at
`assignments/<assignment>.attempt-<n>.worktree-writable-admission.json`, with
its matching schema under `schemas/`; primary-worktree targets never receive
this admission record and continue through the universal callback gate.

### Native managed-worktree execution and duplex primary review

Managed-worktree Codex runs through the native CLI workspace-write path under
the ordinary contained process runner. It does not require the optional hosted
duplex reviewer and therefore does not select app-server for normal isolated
child execution. Issue 28's crate-internal, line-oriented app-server transport
is retained for the stricter primary-writable review boundary. Its protocol
handler receives only a bounded borrowed session after executable validation,
containment attachment, lifecycle registration, tee setup, and the start gate;
it cannot obtain or retain `Child`, raw stdio handles, or an uncontained
`Command`. The writable app-server configuration selects
`approvals_reviewer="user"`; the upstream `auto_review` mode remains experiment
evidence only.

The live Codex 0.144.4 schema exposes client callbacks for approval requests
that Codex chooses to surface. `AskForApproval` has no mode that forces every
in-sandbox read, write, destructive operation, or tool action through the
client. Consequently, approval callbacks alone cannot prove universal
review-before-action, including for sensitive reads, and a static filesystem
sandbox cannot distinguish an allowed claimed write from a forbidden delete
of that same path. MARS therefore refuses writable primary-checkout release
before starting the child. This callback limitation is not a managed-worktree
admission condition: that narrower target is disposable, claim-bound, and
validated before any later publication. Removing the primary-target gate
requires a future protocol mechanism that blocks every relevant proposed
action; the existing callback tests are not evidence that such coverage
already exists.

For surfaced requests, the retained duplex implementation derives policy input
from server lifecycle items, never treats best-effort or missing manifests as a
deterministic allow, appends a redacted authenticated orchestration-journal
record before sending `accept`, and sends a typed `GateDenial` to the same
thread and expected turn before `decline` or `cancel`. The denied item and turn
cannot terminalize until that steer request is acknowledged. Journal failure,
malformed protocol, timeout, cancellation, permission expansion, and missing
manifest all fail closed. Trusted records carry a stable run/review-session
correlation, structured rationale, measured per-decision latency, terminal
item/turn/process evidence, and native review metrics with distinct
action-denial and eligible-run-interruption denominators plus measured p50/p95.

Focused tests run a fake app-server as a real subprocess through the same
interactive runner. The Linux required-containment variant proves both
`VerifiedEmpty` process-tree evidence and verified strict-offline-workspace
side-effect evidence while exercising journal-before-accept ordering, typed
denial/acknowledgement before decline on the same child, absence of a
post-approval action marker on denial or journal failure, and protocol-loss
evidence retention. It skips only when required containment itself is
unavailable; ownership or protocol failures remain failures. Separate
trusted-best-effort compatibility tests are explicitly nonpublishable and do
not claim verified evidence. These tests validate the bounded duplex
primary-review path; managed-worktree coverage instead exercises native
workspace-write launch and does not claim universal action interception.

For worker assignments, child orchestrators never launch the supplied terminal
worker templates themselves: only MARS launches authored Workers, on its
managed parent route, and a plan that combines authored Workers with a
`primary_worktree` execution target is refused at plan validation. If MARS
supplied no Worker results, the child stops before mutation and reports the
exact blocked worker task. For child assignments with workers,
the retained supervisor runner requires structured terminal audit evidence before
accepting the child report: the parent launches a read-only `REVIEW_AUDITOR`
subprocess and requires an accepted AuditorReport with `role=auditor`,
`no_further_delegation=true`, `read_only=true`, and coverage for all assigned
worker ids. A child-side review auditor is advisory unless the parent MARS/O2
acceptance gate collects and accepts it. The accepted parent-launched
AuditorReport is appended to the child `audit_reports` field.
If a child declares worker assignments but returns zero `worker_reports`, the
child report is rejected as structurally incomplete. If a child has no worker
assignments but leaves a non-empty child worktree diff, the retained runner
still launches the parent read-only `REVIEW_AUDITOR` and requires it to cover
the child orchestrator id and changed paths.
The retained supervisor runner does not apply worker changes to the primary worktree
automatically. Omitting `--max-concurrent-children` selects `auto`, which
derives entrypoint concurrency directly from measured host memory,
file-descriptor, and disk capacity — bounded on Linux by the host's ordinary
systemd containment execution slots (`available_parallelism`) so each run stays
within its measured containment slot bound (containment slots remain shared
with other concurrent runs by the same user) — rather than a hardcoded 4/8
ceiling. Final admission always takes the minimum of the measured/configured
host bound (including Linux containment slots when applicable) AND any explicit
`--max-concurrent-children`, plan `concurrency.*`, `--provider-inflight-limit`
(unbounded by default unless explicitly configured), and `--quota-config` bounds
— an explicit `--max-concurrent-children` value never bypasses the host
capacity bound. During execution, budget-pressure dynamic fan-out reduction
narrows concurrency as remaining budget tightens, and the swarm-health circuit
breaker halts new admissions on failure/retry spikes while draining active
children. There is no live provider probing: `provider_inflight_limit`,
`--provider-inflight-limit`, and `--quota-config` are operator-supplied quota
inputs. Host available/per-child inputs can likewise be specified in a plan's
`concurrency` object or with the corresponding `--host-*-available-*` and
`--host-*-per-child-*` flags. Whenever any of host memory, file-descriptor, or
disk capacity cannot be measured (and is not explicitly configured), admission
fails closed to `host_fallback_children` (default one child), so hosts where
RAM, FD, and disk cannot all be measured require explicit host capacity inputs
or `--host-fallback-children` to exceed 1. Zero inputs are rejected before
dispatch.
A run-wide Worker dispatch gate bounds total concurrent Workers across the run
— including direct top-level Workers and nested isolated Workers across
concurrent coordinators — within the run's resolved concurrency bound
(including the measured Linux containment slot bound when applicable) and
narrows dynamically under budget-pressure fan-out reduction; note that Linux
containment slots remain shared with other concurrent runs by the same user. At
width one, isolated nested Workers run in authored order through settlement.
Observed budget exhaustion records typed admission refusals for queued
Workers without another provider invocation.
`max_child_assignments` separately bounds plan fan-out; it is not the concurrency
limit.

```json
{
  "concurrency": {
    "max_concurrent_children": 8,
    "provider_inflight_limit": 6,
    "host_memory_per_child_mib": 1024,
    "host_fds_per_child": 128,
    "host_disk_per_child_mib": 512,
    "host_fallback_children": 1
  }
}
```

Every newly finalized `supervisor-final.json` carries
`role_economics_profile.schema_version=6` plus execution telemetry: planned,
started, and completed assignment counts; the resolved configured child bound;
scheduler-observed peak and active-interval mean concurrency; configured and
resolved model/reasoning bindings for every role; resolved effort for every
assignment duty in `assignment_effort_bindings`; and usage/cost with explicit
observation markers. `concurrency.policy_input` contains canonical JSON for
evaluation compatibility, while `concurrency.policy_input_details` retains the
typed entrypoint, plan, CLI, provider-quota, measured/configured host-resource,
and resolved-minimum inputs with `scheduler_observed` provenance. Missing
catalog, runtime-default model, nested-worker usage, and unpriced cost values
remain explicit unavailable observations. A width-one run with multiple
independent assignment or spec scopes emits a final-report warning. Readers
continue accepting historical reports that omit this block or carry economics
profile schema versions 1 through 5; the generated schema describes the required
version 6 contract for newly finalized reports. Version 4 profiles and the
withdrawn model-tier profile name remain deserializable compatibility input.

A worker assignment may opt into `"kind":"megafile_decomposition"` only with an
exact canonical `"target_path"` inside its assigned paths. Ordinary assignments
must omit `target_path`. Accepted worker reports preserve that typed pair,
bounded `bloated_file_flags`, and exact decomposition output evidence through
the child report. A successful decomposition worker must list the exact target
in `files_changed` and return
`decomposition_completion={"target_path":"...","replacement_paths":["..."]}`
with at least one distinct canonical replacement also present in
`files_changed`; target-only, ordinary, unrelated, and no-op pseudo-completions
are rejected. The supervisor final report deduplicates flags into
`bloated_file_flags` and merge-ready output evidence into
`decomposition_candidates`. The latter name is deliberate: supervisor work
remains isolated, so successful worker/report evidence is not an accepted
decomposition. Only a later successful `merge apply` backed by the required
reviewed preview, `--decomposition-target ...`, `--decomposition-run-id ...`,
and `--reviewed-watermark <unchanged-preview.json>` using that same finalized
run evidence writes the authoritative `accepted_decomposition` history record.

In `auto` mode, every hierarchy-ready assignment from independent roots can run
concurrently up to the measured host-capacity bound, but only when normalized
path sets are disjoint. Equality, ancestor, and descendant relationships use
the same overlap semantics as path claims. Same-lineage scope overlap is
permitted by validation because parent admission gates serialize ancestors and
descendants; cross-subtree overlap remains rejected. The scheduler scans ahead
for later ready, disjoint roots, so a waiting descendant or active overlap does
not impose unnecessary head-of-line blocking. Retries and the parent review
auditor remain inside the assignment's slot. An ordinary assignment failure
suppresses its descendants but does not stop unrelated roots; a fatal scheduler
abort stops new starts and joins every active call before returning.

Before admitting more ready work, the Issue #24 swarm-health cascade circuit
breaker evaluates recent coordination outcomes. Repeated coordination failures
trip the breaker, journal the transition, stop pending assignment admission,
drain active assignments, release their resources, and expose the trip plus
recovery guidance in status/final-report evidence. The breaker is the safety
backstop that makes a higher automatic default practical; it does not raise the
measured capacity bound or allow overlapping claims to run together.

Concurrent outcomes are stored by plan index, keeping final reports, command
records, findings, releases, and deterministic artifacts in plan order. Event
journal appends are synchronized and well formed, although completion events
may interleave. Concurrent invocations use unique bounded scratch roots to
avoid collisions; an effective width of `1` retains the legacy literal scratch
names.
`max_child_retries` defaults to `0` and may be set up to `2`; retries are only
used for child report-shape failures such as missing or invalid report JSON or
the wrong report id/role, and the retry prompt includes corrective feedback.
`max_child_processes` is accepted only as a legacy JSON alias and normalized out
of reports. The command refuses to start when the primary worktree is dirty; use
`--allow-dirty-primary` only when the operator has reviewed that state. The
primary worktree dirty-path set is rechecked after each child process and any
newly dirty primary paths fail that child assignment. Tests use
fake subprocesses by default and do not require network access, provider
credentials, or a real Codex login.

Run the fake-first autonomous workflow:

Start a task with `mars <instruction>` or `mars run`. Both use the same
execution pipeline. Existing scripts can still use the hidden `mars supervise`
compatibility command.
Use `mars -- <instruction>` if its first word matches a subcommand or starts
with `-`, for example `mars -- review the parser`. Literal routing starts a
live supervised run with normal account, model, and admission requirements;
explicit subcommands and top-level options retain their normal meaning.
`run` accepts a positional JSON supervisor plan or decomposes
`--from-goal <file>` through the same planner as `plan`, then
executes the validated plan through the live supervisor gates. Pass
`--runtime fake` for the deterministic in-process Fake runtime. A bare
`mars <instruction>` routes through `--literal-goal`, with extra words kept
as goal text. New goal/spec runs without `--runtime` use provider-neutral,
account-bound normal intake and the loaded routing policy before dispatch;
required account, model, and admission evidence must pass the existing gates.
Explicit `--runtime` retains operator selection; positional plans and resumed
runs retain plan-runtime sniffing when it is omitted. Omitting
`--codex-bin` does not select Fake. Stay local with
`run --literal-goal ... --runtime fake`.
When running a JSON plan or a goal file, supply the reviewed
`--machine-global-config` and `--machine-global-runtime-root-id` bindings.
A literal goal can resolve the default machine-global binding.
`inbox run` remains the fake-first reaction loop and
still dispatches selected item work through the autopilot library path.

`mars autopilot plan` and `mars autopilot run` are retired and fail closed
before side effects with
`autopilot plan/run is retired; use literal instruction routing: mars <instruction>`.
Remaining `mars autopilot status/collect/artifacts` inspect leftover
`.mars/autopilot/runs/<run-id>/` reports.

This increment does not revive the legacy Autopilot repair/publication loop.
Leftover plan fields for outer validation, reviewer, forge, repair count,
publish mode, and `auto_merge` remain accepted only as library/inbox
compatibility input and cannot dispatch those effects. Supplying the legacy
`--reviewer-command` fails closed. The supervisor's own worker/auditor gates
are authoritative. A successful Fake result is isolated and non-publishable,
so Fake-generated follow-ups cannot enter an effectful queue. The live spine
never applies a result to the primary worktree, publishes it, or merges it.
Human-reviewed arbitration and explicit preview/apply remain separate
commands.

Leftover Autopilot plan fields remain library/inbox compatibility input, not
a live `autopilot run` recipe:

```json
{
  "version": 1,
  "task": {
    "title": "Update README",
    "body": "Make the README clearer without touching Rust code."
  },
  "assigned_paths": ["README.md"],
  "semantic_symbols": [],
  "semantic_modules": [],
  "validation_commands": ["cargo test"],
  "max_repair_attempts": 1,
  "forge_mode": "fake",
  "reviewer": {
    "mode": "fake"
  },
  "publish_mode": "draft_only",
  "auto_merge": false
}
```

```bash
cargo run -- run --literal-goal "Update the README without touching Rust code." \
  --repo . \
  --runtime fake \
  --machine-global-config /etc/mars/machine-global.json \
  --machine-global-runtime-root-id runtime --json
cargo run -- run --from-goal goal.md --repo . \
  --run-id readme-goal-demo \
  --runtime fake \
  --machine-global-config /etc/mars/machine-global.json \
  --machine-global-runtime-root-id runtime --json
cargo run -- inbox run --repo . --run-id inbox-demo --json
cargo run -- autopilot status readme-demo --repo . --json
cargo run -- autopilot collect readme-demo --repo . --json
cargo run -- autopilot artifacts latest --repo . --json
cargo run -- review pr 123 --repo . --json
cargo run -- review pr 123 --repo . --reviewer-program tools/reviewer --reviewer-arg strict --json
```

Plain task files are accepted too; the first non-empty line becomes the title.
When a plan omits `assigned_paths`, autopilot uses a conservative task-to-path
proposal helper that looks at repository paths, Rust semantic names, and common
task wording instead of defaulting only to `README.md`. The helper is only a
starting point: hard sync claims, semantic coordination, live locks, and PR
safety gates remain authoritative, and ambiguous tasks are kept conservative.
Autopilot stores
`plan.json`, `supervisor-plan.json`, `supervisor-report.json`, `pr-report.json`,
`review-report.json`, and `final-report.json` under
`.mars/autopilot/runs/<run-id>/`. The final report embeds the exact typed
`SupervisorFinalReport`: `GateDenial`, `EnvironmentFailure` (including
`runtime_model_catalog_unavailable`), role economics/usage attribution, and
autonomy KPIs are composed rather than translated into a second vocabulary.
Autopilot does not recompute KPI rates or denominators; the supervisor aggregate
is the only KPI observation. Reports use repo-relative paths and omit nested
merge-preview paths and full diffs.

The disabled legacy implementation remains source-only design reference for a
deterministic child subprocess, forge, reviewer, repair loop, and publication
receipts. The live spine does not call that loop; `autopilot plan/run` remain
retired. Forge, PR, review, validation, repair, push, and merge operations in
that loop remain unreachable. The legacy
`--reviewer-command` shell-string option is retained only for an explicit
fail-closed compatibility error and cannot grant real review authority. The
following external-review rules document that disabled reference surface, not
an active Autopilot dispatch. A JSON reviewer configuration uses
`mode: "external_command"`, a canonical
repo-relative or absolute `program`, and bounded `args`. PATH lookup, shell
strings, and shell `-c` are refused. The independent review report uses a
separate reviewer identity from the child worker, includes
structured findings with `blocking`, and currently reports
`ci_reaction_supported=false`. Reviewer configuration serializes as version 1;
an omitted config version remains accepted for compatibility, while unknown
fields are rejected recursively. Fake mode rejects external-program fields.
External-command mode rejects fake-only fields and uses a 300-second timeout
unless an explicit 1-to-86400-second value is provided. Program symlinks are
rejected; a script must use a single absolute shebang interpreter, whose
canonical regular-file identity and content are bound as well. A configured
native shell, language interpreter, or command dispatcher cannot act as the
authoritative reviewer program, including stdin/eval forms such as `sh -s`,
`python -`, or `node --eval`; this prevents the review request JSON itself from
becoming executable program text. A reviewer script with a direct native
shebang remains supported, while dispatcher shebangs are refused.

An external reviewer receives strict version-1 JSON on standard input and must
return one strict UTF-8 JSON object on standard output. The JSON result is
limited to 256 KiB, process capture is limited to 4 MiB per stream, truncated
output is refused, and nested unknown fields or mismatched target, attempt,
repository-relative paths, reviewer identity, or request binding are rejected.
The selected program and any script interpreter are opened without following
links, bounded and hashed, then copied with create-new semantics into an
owner-private runtime directory. Verified authority captures the materialized
program and, for scripts, its materialized native interpreter before the
systemd start gate opens. The bounded request descriptor is authenticated by a
digest fixed in the transient unit's argument vector; the helper revalidates
the bound identity and content, copies each entry image into a sealed memory
file, and executes by descriptor rather than reopening the launch pathname.
The source pathname is not passed to the process runner. This closes the
same-UID pathname-replacement gap for the entry images, but does not pin their
dynamic-library or language-module dependency closure. The authority path also
requires the running `mars` helper and all of its ancestors to be root-owned and
non-writable, so development and user-local binaries fail closed. Test-only
nonpublishable simulation remains unpinned and cannot create an authority
receipt. The parent derives the reviewer identity from the copied bytes and
bounded argv, and binds each request to the pre-run repository
snapshot, canonical request, sanitized-view manifest digest, effective timeout,
and sandbox-policy version;
the reviewer must echo that binding. Report strings alone do not grant real
publication authority: the Review boundary also returns a non-serializable
in-process receipt bound to the same repository, direct program and argv,
target, attempt, changed paths, diff summary, request binding, and derived
reviewer identity. Autopilot requires that exact receipt together with a
version-1 successful `Passed` report before Git or GitHub publication. Fake
review, the legacy shell-string input, and a syntactically plausible but
unreceipted report remain non-authoritative. A bounded descriptor prewalk rejects
oversized or excessive ignored/untracked trees before Git status construction.
Verified review separately constructs an owner-private sanitized view outside
the source repository. Its descriptor-stable manifest contains existing tracked
entries plus untracked non-ignored entries, their ordinary permission and
executable bits, and internal relative symlinks only when the lexical target is
a selected regular file or directory. `.git`, ignored content, and untracked or
ignored `.mars` runtime data are absent. A tracked `.mars` entry or a requested
changed path below `.mars` fails closed because an authoritative reviewer may
not pass content it was not shown. Gitlinks, sparse-missing or unmerged index
entries, case and file/directory collisions, hard links, special mode bits,
special files, escaping or dangling links, and bounded path/depth/count/byte
overflows also fail closed. Files are copied from no-follow source descriptors into
create-new destination descriptors, and the selected source and view manifests
are reverified before and after execution. The reviewer runs with this view as
its working directory; canonical changed paths and the bounded diff summary
remain parent-supplied JSON input, so Git administrative state is unnecessary.

The complete parent snapshot still covers
tracked, untracked, and ignored content, modes, link targets, file generations,
Git HEAD/ref/index/packed-ref state, and linked-worktree identities. Hard links,
special files, external links, and gitlinks fail closed. Concurrent changes to
those enumerated worktree entries, bound program/interpreter files, HEAD and its
bound ref, packed refs, index, worktree backlink, or bound MARS-state identity
invalidate the result; unrelated Git administrative files are not claimed as
part of this snapshot. Sensitive output is redacted and converted into a
blocking failed review.

The verified external-review runtime enforces both a read-only view and a
restricted root namespace with no network access. A read-only tmpfs replaces
the unit root. The configured path and bind sets re-expose the sanitized view,
the secret-free materialized reviewer program/interpreter directory needed by
the sealing helper, `/nix/store`, exact root-owned guardian/helper executable
aliases, and the identity-bound unit runtime. The policy also requests
systemd-managed private `/proc` and `/dev` views under the existing `Protect*`,
`ProcSubset`, and `PrivateDevices` checks. The original worktree, Git
directory and common directory (including MARS state and authentication keys),
and their parent data roots must have effective `InaccessiblePaths` properties
and verified systemd inaccessible-placeholder mounts before the start gate is
released. The authentication key is neither read for view construction nor
copied into the child namespace. Private `HOME`/`TMPDIR`, the descriptor,
mount report, and start/owner gates live only in the verified unit runtime.
Unexpected entries in the configured `BindReadOnlyPaths`, `ReadOnlyPaths`,
`BindPaths`, `ReadWritePaths`, and `InaccessiblePaths` sets, or a missing or
mismatched required mount or mask, fail closed. This does not claim a complete
allow-list inventory of systemd-created API VFS mounts such as `/proc`, `/dev`,
or `/sys`; their exact runtime layout remains part of strict-runtime validation.
The configured Nix-store view does not expose a general `/usr` or `/etc`;
non-Nix loader/library layouts therefore remain unsupported rather than
widening the host view. The reviewer can still inspect the explicitly visible
whole `/nix/store`, its own materialized entry images, and the systemd-created
API VFS surface. Those remain confidentiality boundaries; the source worktree
and ignored files are instead required to stay behind verified inaccessible
masks.

Autopilot refuses launch when the primary worktree is dirty unless
`--allow-dirty-primary` is supplied, or when active sync claims, semantic
intents, or active/blocked live claim locks overlap its target paths. These
checks run before artifact reservation and again immediately before supervisor
dispatch. Refusal JSON uses the shared `GateDenial` envelope. The supervisor
then remains responsible for bounded depth, claim admission, repository
cleanliness, journal, breaker, child/auditor acceptance, evidence-only re-audit,
and final primary-integrity checks. Plan files and nested task, path, semantic,
review, and command collections remain bounded and validated before dispatch.
External finding summaries, suggested fixes, next actions, diagnostics, and
finding paths remain available in bounded review artifacts but are never copied
into a later supervisor task. Retry prompts contain only a parent-selected
fixed reason code and validated blocking/severity counts.
Autopilot never auto-merges: `auto_merge=true` is accepted and reported as
requested, but `auto_merge_performed` is always `false`.

### Autopilot spine safety ledger

| Protection re-enabled or consumed                                           | Satisfaction and retained failure path                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Fail-capable evidence                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| --------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repository-cleanliness capability and primary isolation                     | Issue #11 (`42f51aa`) capability-binds managed worktree creation. Autopilot checks dirty primary and repository bindings twice; supervise compares its final primary snapshot and fails the run on drift. The E2E independently compares complete HEAD identity/tree, exact index storage/entries, every HEAD- or index-tracked worktree path's content or link target, mode, missing/type state, and raw porcelain-v2 status flags. No result is applied to primary.                                                                                                                                                                                                                         | `autopilot_rechecks_dirty_primary_immediately_before_supervisor_dispatch`, `dirty_primary_refusal_emits_public_json`, and `fake_autopilot_depth_two_e2e_is_gated_durable_and_primary_untouched` fail if the pre-dispatch guard, typed dirty denial, or complete before/after snapshot equality regresses. `primary_git_snapshot_detects_complete_state_drift` independently fails unless otherwise omitted tracked content, mode, index storage/entries, status flags, and HEAD/tree changes are observable.                            |
| Typed path ownership                                                        | Issue #29 (`a38d6bc`) provides `GateDenial`. Overlapping durable sync claims, semantic intents, and live locks all become `claim_conflict`; the command finalizes a refusal without starting supervise.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `active_sync_claim_is_a_typed_preflight_refusal`, `active_semantic_intent_is_a_typed_preflight_refusal`, and `active_live_lock_is_a_typed_preflight_refusal` independently seed each store and fail if its guard is bypassed.                                                                                                                                                                                                                                                                                                           |
| Depth, scheduling, journal, and breaker gates                               | Issues #9 (`1a9642e`, `6bc7e44`), #10 (`9b87d2d` through `61d1179`), and #24 (`d5b46ee`) made these live supervise gates. Autopilot accepts only the fixed depth-2, non-recursive assignment spine and calls that public path; other integer depths and non-empty recursive assignments become a typed `approval_review`/`permission_expansion` refusal before supervise dispatch, while malformed depth is invalid. Goal decomposition now uses the same validated in-tool planner from both live run entrypoints. Accepted publishable licensed-breakage follow-ups may add one command-level generated batch; evidence for a further batch becomes a typed `permission_expansion` refusal. | `fake_autopilot_depth_two_e2e_is_gated_durable_and_primary_untouched` requires a terminal worker, read-only auditor, review-lens aggregate, and durable supervise report. `autopilot_run_refuses_max_depth_three_with_typed_permission_expansion` and `autopilot_run_refuses_recursive_assignments_with_typed_permission_expansion` require a nonzero CLI result, the exact typed denial, a null embedded supervisor result, and no `.mars/o2` dispatch artifacts. Existing supervise journal/scheduler/breaker tests remain unchanged. |
| Writable-child containment boundary                                         | Managed-worktree Codex uses native workspace-write under the verified outer boundary and does not require an app-server `All` callback. The primary-writable target still fails closed when universal callback coverage is absent, and Autopilot does not bypass that refusal. Fake executes in process and never invokes `codex_bin` or task text.                                                                                                                                                                                                                                                                                                                                           | Managed-worktree launch tests require native execution and retained child-worktree isolation; the primary-target coverage test retains the containment refusal; `fake_runtime_never_executes_codex_bin_or_task_text_and_is_never_publishable` fails if Fake launches an executable or becomes publishable.                                                                                                                                                                                                                              |
| Acceptance lenses, megafile evidence, re-audit, claim lifecycle, and timing | Issues #16 (`9a88d44`), #19 (`098eb6a`), #30 (`80cce22`), structural extractions #45 (`bfb59ba`) and #49 (`8399ad8`, merged by `8bda772`), #50 (`f9b4b33`), #51 (`76bc21c`), and #53 (`469e3a6`) are consumed through the complete supervisor report rather than reimplemented. Their own failure paths continue to make the supervisor non-successful/non-publishable.                                                                                                                                                                                                                                                                                                                       | The depth-2 E2E requires worker, auditor, and `review_lens_aggregate` output. Existing focused supervise tests for each gate remain load-bearing and unchanged by the Autopilot wrapper.                                                                                                                                                                                                                                                                                                                                                |
| Typed environment failures                                                  | Issues #31 (`5655419`) and #47 (`74369ac`) provide `EnvironmentFailure`, including `runtime_model_catalog_unavailable`. Autopilot embeds the supervisor report unchanged and performs no dispatch/publication after catalog failure.                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `runtime_catalog_failure_composes_typed_environment_failure_without_dispatch` uses a missing Codex runtime and fails unless the exact typed category is nested in the Autopilot report.                                                                                                                                                                                                                                                                                                                                                 |
| Economics and KPI composition                                               | Issues #34 (`285c517`) and #35 (`60ad4f9`) provide role economics, honest usage attribution including `not_process_observable`, and supervisor KPIs. Autopilot passes those fields through without inventing cost observations or recomputing rates.                                                                                                                                                                                                                                                                                                                                                                                                                                          | `public_json_shape_is_stable_and_sanitized` requires the nested role-economics profile and `supervisor_aggregate` KPI observation. Existing supervisor economics/KPI gate tests retain their refusal assertions.                                                                                                                                                                                                                                                                                                                        |
| Machine-global destructive staging cleanup                                  | Issues #44 (`0217cfb`), #48 (`5b3d8ba`), and #54 (`4491bf3`, merged by `a76a4b9`) bind both child-orchestrator and parent review-lens auditor staging cleanup through `SupervisorRunOptions`. CLI omission fails in argument parsing; programmatic omission fails before repository/plan effects; missing/partial or denied binding refuses cleanup and preserves staging. Fake creates no external staging and therefore records no fabricated cleanup.                                                                                                                                                                                                                                      | `autopilot_run_cli_requires_machine_global_binding_before_effect_artifacts`, `autopilot_missing_retention_binding_fails_before_any_repository_or_runtime_side_effect`, and existing `supervise_dispatch_refuses_a_missing_staging_cleanup_binding` plus child/auditor binding tests fail if any reached destructive launch loses its binding.                                                                                                                                                                                           |
| Human-only integration                                                      | Issue #17 (`9f92b3e`) exposes arbitration only as an opt-in proposal. Generated follow-ups can run only as isolated ordinary supervisor work; Autopilot never calls publication, arbitration, or the merge preview/review/apply workflow, and legacy `auto_merge` is recorded only.                                                                                                                                                                                                                                                                                                                                                                                                           | `auto_merge_request_is_recorded_but_never_performed` asserts the false capability fields and exact primary HEAD/index/files; `legacy_reviewer_command_refuses_before_autopilot_artifacts` and the legacy validation/reviewer plan tests fail if the legacy publication loop becomes reachable.                                                                                                                                                                                                                                          |

`mars autopilot plan` and `mars autopilot run` are retired and fail closed
before side effects. Effectful `mars inbox run` and `mars inbox watch`
remain live: they dispatch selected item work through the autopilot
library path, so they inherit its machine-global binding requirement
whenever item work launches that path.

Run the fake-first inbox reaction loop:

```json
{
  "version": 1,
  "repository": { "version": 1 },
  "permission_mode": "fake",
  "selection": { "version": 1, "max_items": 2 },
  "max_repair_attempts": 1,
  "default_validation_commands": [
    {
      "version": 1,
      "name": "smoke",
      "command": "cargo test",
      "timeout_seconds": 60
    }
  ],
  "default_assigned_paths": ["README.md"],
  "privacy": { "version": 1, "allow_private_bodies": false }
}
```

```bash
cargo run -- inbox scan --repo . --json
cargo run -- inbox run --repo . --run-id inbox-demo --json
cargo run -- inbox run --repo . --run-id inbox-codex --permission github_local --codex-bin codex --json
cargo run -- inbox run --repo . --run-id inbox-quota \
  --max-rolling-tokens 42000 --max-rolling-cost-usd 12.5 --json
cargo run -- inbox intake --pr 123 --repo . --codex-bin codex --json
cargo run -- inbox status inbox-demo --repo . --json
cargo run -- inbox collect inbox-demo --repo . --json
cargo run -- inbox watch --repo . --poll-seconds 60 --once --json
cargo run -- inbox artifacts list --repo . --json
```

For authenticated GitHub review triage, direct `inbox scan`, `run`, and
`watch` accept `--review-policy-file /absolute/operator/policy.json`. The
operator file must be outside the source repository in an owned,
non-group-writable directory; it must be a regular single-link UTF-8 JSON
file opened without following links. This input is supported on Unix. Its
closed version-1 shape is `{ "version": 1, "repository": <ForgeRepository>,
"policy": <ReviewLoopPolicy> }`: `repository` binds the exact canonical
GitHub locator and provider repository ID; `policy` names independently
trusted actor IDs, roles, required checks, approval count, and attempt limit.
For every repository or actor `stable_id`, use MARS's canonical
`node:sha256:<lowercase SHA-256 of the raw GitHub node ID UTF-8 bytes>` form.
The raw `node_id` from GitHub is not itself a matching `stable_id`. Bind actor
handles in lowercase and kinds to the provider's `User` (human) or `Bot`
identity; a required check must name its independently approved actor in the
same form. The following sample values are hashes of the illustrative raw IDs
`R_APPROVED`, `U_REVIEWER`, and `B_CI`; replace them with independently
approved real identities before use, rather than copying a PR's participants:

```json
{
  "version": 1,
  "repository": {
    "provider_id": "github",
    "canonical_locator": "github.com/example/project",
    "provider_repository_id": {
      "provider_id": "github",
      "kind": "repository",
      "stable_id": "node:sha256:1eddabd711a92eac167e58e26a2832c006eceefefd8d560eb442f60712be0ee6"
    }
  },
  "policy": {
    "trusted_feedback_actors": [
      {
        "identity": {
          "provider_actor_id": {
            "provider_id": "github",
            "kind": "actor",
            "stable_id": "node:sha256:77a2a0fbff42dabcdd5e048c636e2eb956bc02178ba79863929c5f31ebb46540"
          },
          "canonical_handle": "reviewer",
          "expected_kind": "human"
        },
        "role": "human_blocking"
      },
      {
        "identity": {
          "provider_actor_id": {
            "provider_id": "github",
            "kind": "actor",
            "stable_id": "node:sha256:2ad315ab7dc36665b9b36c1464907bddb43a7e9c5ed28001179de28ea3da9ac6"
          },
          "canonical_handle": "ci-bot",
          "expected_kind": "bot"
        },
        "role": "bot_advisory"
      }
    ],
    "required_checks": [
      {
        "name": "ci",
        "trusted_actors": [
          {
            "provider_actor_id": {
              "provider_id": "github",
              "kind": "actor",
              "stable_id": "node:sha256:2ad315ab7dc36665b9b36c1464907bddb43a7e9c5ed28001179de28ea3da9ac6"
            },
            "canonical_handle": "ci-bot",
            "expected_kind": "bot"
          }
        ]
      }
    ],
    "minimum_approvals": 1,
    "max_attempts": 2
  }
}
```

The policy is frozen once per command invocation. A run archives its raw
bytes and canonical binding in private finalized Inbox artifacts, alongside
an initial current-head review state for every successfully observed PR.
Omitting the flag preserves the existing `policy_unavailable` GitHub report
and Fake behavior. Review readiness never authorizes fix dispatch, comments,
or merge. Authenticated GitHub review threads carry `isOutdated` separately
from `isResolved`. A current thread follows the existing comment triage;
an outdated thread or legacy thread without currency evidence blocks readiness.
For a real GitHub PR repair with an explicitly bound policy, each attempted
Autopilot invocation first consumes one repository-authenticated slot under
that policy's `max_attempts`. The durable key is the GitHub repository ID and
PR number, so changing the PR head or supplying a new policy file does not
reset prior consumption. Failed, refused, and interrupted reservations remain
spent; exhaustion refuses new repair dispatch before model budget reservation.
These slots do not establish that feedback was addressed, grant readiness, or
authorize a comment, publication, or merge. Fake, issue, and no-policy paths
retain their existing behavior.
For a trusted same-repository GitHub PR, repair starts its isolated managed
child at the authenticated PR head even when the primary checkout has a
different HEAD. Missing exact PR commits use the existing bounded, fixed-ref
object transport and a fresh source check. The primary checkout stays at its
own HEAD; repair candidate evidence and any verified child commit cover only
changes after the PR head. A fork or source drift detected by those checks
refuses model dispatch.
This repair path still does not update the original PR branch or grant comment
or merge permission.

`mars-inbox.json` is optional. Without it, `mars inbox scan` uses deterministic
fake local data: one safe issue candidate, one PR candidate with requested review
changes and failing CI context, one unsafe item that is skipped, and duplicate
skipping evidence. Public JSON uses the typed schema fields `version`, `repo`,
`action_policy`, `github_enabled`, `success`, `refused`, `refusals`,
`candidate_count`, `selected_count`, `items`, and `next_action`; `repo` is the
public `"."` placeholder rather than a local absolute path. Item bodies are
bounded summaries with token-like values redacted, private key material refused,
and local absolute paths such as `/mnt/...`, `/home/...`, or `C:\Users\...`
rejected.

Inbox config files are bounded to 256 KiB, must be regular UTF-8 files, and are
opened without following a link. Unknown fields and unsupported schema versions
are rejected at every config level before scanning or acting. Omitted versions
remain compatible with version 1, and legacy validation-command strings remain
accepted. Selection is limited to 100 items, 32 labels, 32 validation commands,
128 assigned paths, 64 privacy terms, and 8 repair attempts; individual labels,
commands, paths, timeouts, body-summary limits, repository selectors, and
`codex_bin` paths are also bounded and reject control characters or noncanonical
values. CLI overrides pass through the same validation.

Each issue or pull request includes a versioned `source_snapshot` binding. It
binds the source provider, canonical repository selector, opaque durable local
repository identity, issue/PR kind and positive number, stable `source_key`,
`updatedAt`, and—for pull requests—the exact `headRefOid` and `baseRefOid`.
The deterministic digest is validated when deserialized and again before an
item is used. Duplicate detection remains stable by repository, kind, and number
while the snapshot digest separately identifies the observed source revision.
Fake fixtures use fixed timestamps and canonical fake OIDs for reproducibility.

`mars inbox run` and `mars inbox watch` execute effectfully. Items that need
repair remain on the ordinary Autopilot repair path, whose supervisor cascade
derives the capability-bound repository cleanliness input before creating
managed worktrees. Watch also offers bounded, source-bound open-PR tasks to the
authenticated intake lane; `mars inbox intake --pr <number>` re-observes the
exact provider-owned PR before admitting that lane. `scan`, `status`, `collect`,
and read-only artifact inspection remain available. The fake-first reaction
flow described below is the executable behavior; the unbound Fake reviewer
still stops as nonpublishable before real publication effects.

`mars inbox run` accepts optional workspace rolling-quota ceilings
`--max-rolling-tokens`, `--max-rolling-cost-usd`, and
`--rolling-window-seconds`. A quota is bound only when at least one of
`--max-rolling-tokens` or `--max-rolling-cost-usd` is set; `--rolling-window-seconds`
alone is ignored. Values must be finite and positive. When a ceiling is set
and the window is omitted, the window defaults to 86400 seconds (24 hours).
These flags are inbox-run ceilings across Autopilot dispatches in the
workspace rolling ledger; they are not the supervise/autopilot per-run
`--max-tokens` / `--max-cost-usd` / `--max-duration-seconds` flags, which
`inbox run` rejects. `inbox watch` and `inbox workspace run|watch` do not
expose the rolling-quota flags. When a rolling quota refuses further work,
the run records `status=refused` and the next action asks the operator to
increase or wait for the quota. A rolling USD ceiling follows the same
operator-contract rule as `--max-cost-usd`: placeholder catalog rates leave
cost unavailable, and admission fails closed with `MissingCostEstimate` until
an explicit versioned contract applies. An explicit zero-price contract remains
valid with recorded provenance. See
[Operator pricing](../OPERATOR_PRICING.md).

Inbox runs write public-safe artifacts under `.mars/inbox/runs/<run-id>/`,
including `scan-report.json`, `selected-items.json`, `item-<n>-plan.json`,
`item-<n>-autopilot-report.json`, `item-<n>-github-report.json`, and
`final-report.json`. Reports use repository-relative paths and do not include
full diffs, raw secret values, credentials, or local absolute paths.

GitHub inbox intake is explicit opt-in. `--permission fake` is the default and
does not require network access or credentials. `github_read` reads live issues
and PRs through `gh` but only writes plans and reports. `github_local` reads live
GitHub and runs local repair with fake PR publication and no source comments.
`github_pr` reads live GitHub, runs repair, and publishes a draft PR through the
GitHub forge without commenting on the source item. `github_full` also comments
on the source issue or PR after success. `github_git` reads live GitHub issue/PR
items through `gh`, runs repair, pushes the branch through real Git, and does
not create a GitHub PR or comment on the source item. Hyphen aliases such as
`github-read` are accepted. Legacy `--github` and `action_policy: "github"` keep
the old full behavior unless `permission_mode` explicitly overrides them. Fake
PR review and failing CI context are converted into autopilot repair plans with
assigned paths, reasons, and validation expectations. Inbox also preserves the
same path-scoped safety boundary as autopilot: it refuses dirty primary worktree
files, active local locks, active sync claims, active semantic intents, and
active/blocked live claim locks only when they overlap selected target paths,
while ignoring its own `.mars/**` and `.mars-cache/**` runtime artifacts.
Refusal JSON includes paths and lock details. Ordinary repair does not merge.
Only the authenticated clean-PR intake lane may merge, and only under
`github_full` after fresh provider ground truth, approved-actor binding,
producer/auditor separation, passing CI, exact source/head/base/path identity,
clean merge simulation, and merge-receipt verification all pass; every failed
gate reports a blocked lane without a verified merge.
Live GitHub intake uses the same pinned trusted `gh` network boundary as
publication: private host-specific token/config state, a minimal environment,
bounded capture and timeout, an exact host-qualified `--repo`, and a fixed
allowlist for issue/PR list arguments. Intake snapshots store the canonical
source host separately and fail closed if the origin host, owner, or repository
changes. GitHub source JSON is schema-strict: every requested field must be
present with its declared type; only `author: null` and PR
`reviewDecision: null` are accepted as explicit provider nulls.
Until an external reviewer identity and result are explicitly bound into the
publication evidence, non-dry-run `github_git`, `github_pr`, and `github_full`
runs fail closed; their dry-run plans and read-only intake remain available.

Run the cross-repository inbox workspace supervisor:

```json
{
  "version": 1,
  "default_permission_mode": "github_read",
  "default_max_items_per_repo": 2,
  "strict": false,
  "repositories": [
    {
      "version": 1,
      "id": "orchestrator",
      "path": "../Multi-Agent_Runtime_System",
      "enabled": true,
      "permission_mode": "github_local",
      "max_items": 1,
      "labels": ["bug"],
      "include_pull_requests": true,
      "include_issues": true
    },
    {
      "version": 1,
      "id": "docs",
      "path": "../project-docs",
      "enabled": false,
      "include_pull_requests": true,
      "include_issues": true
    }
  ],
  "safety": {
    "version": 1,
    "require_clean_primary": true,
    "require_validation_for_publication": true,
    "allow_auto_approval": false,
    "allow_auto_merge": false
  }
}
```

```bash
cargo run -- inbox workspace scan --config workspace-inbox.json --json
cargo run -- inbox workspace run --config workspace-inbox.json --run-id workspace-demo --json
cargo run -- inbox workspace run --config workspace-inbox.json --run-id workspace-dry --dry-run --json
cargo run -- inbox workspace watch --config workspace-inbox.json --poll-seconds 60 --once --json
```

`mars inbox workspace scan`, `run`, and `watch` are implemented. `scan` reads
the workspace config and reports per-repository intake without launching
Autopilot. `run` writes aggregate artifacts under
`.mars/inbox-workspace/runs/<run-id>/` and then executes each enabled
repository through the same inbox run path used by `mars inbox run`. `watch`
polls that run path; `--once` performs a single iteration and returns. `--dry-run`
plans item work and writes reports without launching Autopilot. Workspace
run/watch do not accept the inbox rolling-quota flags; those apply only to
`mars inbox run`.
The retained aggregate design reports `version`, a public-safe `config_path`,
`strict`, repo counts, and one entry per repository with `id`, `enabled`,
`permission_mode`, `status`, `success`, `refused`, optional `message`, and an
embedded `scan_report` or `run_report`. Per-repo repair artifacts remain under
each repository's `.mars/inbox/runs/<run-id>/` tree. Public reports must not
expose local temp paths, credentials, raw secrets, or private bodies.
Workspace configs use the same 256 KiB bounded, no-follow UTF-8 loading and
strict unknown-field/version rules. They support at most 64 uniquely identified
repositories; repository IDs, paths, labels, per-repository item counts, and
canonical resolved-path collisions are validated before any repository scan.

`strict: false` keeps scanning or running later repositories when one repository
is disabled, empty, dirty, or refused; the per-repo entry records the failure.
`strict: true` turns a repository refusal or failure into an aggregate command
failure. Permission modes inherit from `default_permission_mode` and can be
overridden per repository. `github_read` only scans and plans through `gh`,
`github_local` can run local repair without source comments, `github_git` can
plan or perform Git branch publication without GitHub PR creation, and
`github_pr`/`github_full` are used only when explicitly configured. Workspace
inbox is cross-repository supervision, not approval or merge automation:
automatic approval and automatic merge are unsupported, and reports keep
`auto_approval_performed=false` and `auto_merge_performed=false`.

Cleanup examples:

```bash
cargo run -- sync status --repo . --json
cargo run -- worktree pending --repo . --json
cargo run -- worktree remove agent-a --repo . --force --delete-branch
```

### Multi-account registration, pinning and usage (`mars account`)

`mars account` manages several accounts per provider on Linux and macOS (other
platforms report an informative error). By default every provider is in `auto`
mode: MARS selects among all `Complete` accounts by observed usage and reset
timing, burning down quota that is about to expire and avoiding exhausted,
throttled and nearly exhausted accounts. `mars account use` pins a provider to
one account; `mars account auto` returns it to automatic selection.

Providers accept canonical ids or aliases: `codex`/`codex-cli`,
`claude`/`claude-code`, `antigravity`/`agy`/`antigravity-cli`,
`vibe`/`vibe-cli`, `grok`/`grok-cli`, `gemini`/`gemini-cli`, `cursor`,
`copilot`/`github-copilot`. Every subcommand takes `--data-dir <DIR>` (default:
the Coding Agent Manager application directory) and `--json`.

```bash
mars account list                         # all providers, selection mode, accounts
mars account list --provider codex --json
mars account add codex --label work       # OAuth sign-in in an isolated managed home
mars account add agy --label personal
mars account add vibe --auth-kind api-key --api-key-env MISTRAL_API_KEY
mars account use codex work               # pin: disables automatic selection
mars account auto codex                   # back to automatic selection
mars account usage                        # rank, eligibility, utilization, resets
mars account usage codex --account work --refresh --json
mars account remove codex work --yes      # deletes metadata; clears a matching pin
```

API keys are never accepted as flag values (`--api-key` is refused): export the
key in an environment variable and pass its name with `--api-key-env`. The value
is handed to the provider adapter, which writes it to the credential store; it
is never printed. Gemini reads `GEMINI_API_KEY` and Vibe reads
`MISTRAL_API_KEY`; another variable name is copied into that variable inside the
`mars` process only. OAuth sign-in for Codex, Claude, Grok, Gemini and Cursor
runs through the managed login service and requires the default data directory;
Antigravity, Vibe and API-key enrollment honor `--data-dir`.

`usage` reads the durable `usage-ledger.json`; `--refresh` first runs a live
per-account quota observation for every complete account and persists the
snapshots. Eligibility is one of `eligible`, `near_exhaustion` (>= 90% used),
`exhausted`, `throttled` (observed 429 deadline) or `unknown_quota`. An account
without a verified observation reports `utilization: null` and no window or
reset time; MARS never fabricates quota numbers. In `pinned` mode the ranking
is still shown, but no account is marked as the automatic winner.

Example `usage --json` account entry:

```json
{
  "rank": 1, "account_id": "work", "eligibility": "eligible",
  "window_label": "5h", "utilization": 0.3,
  "resets_at": "2026-12-28T10:20:00Z", "resets_in": "in 20m",
  "is_auto_selected": true, "is_pinned": false
}
```

### Design decisions and source-code citation verification

`mars decision` binds architectural design decisions stored in the repository's
authenticated `DecisionStore` to machine-checkable source-code comments using
the language-agnostic syntax `MARS_DECISION_REF(question_key=resolution)`.

Supported comment forms include `//`, `///`, `//!`, `/* ... */` (including
nested Rust block comments), `#`, `--`, `{- ... -}`, and `<!-- ... -->` across
Rust, Python, TypeScript/JavaScript, Go/C-family, shell, YAML, SQL, Haskell,
and HTML/Markdown comments. Multi-line string literals (Rust normal/raw strings,
Python triple-quoted strings, JS/TS template literals) and fenced Markdown
examples are ignored; English apostrophes in YAML/HTML/Haskell/prose do not
swallow trailing comments. Malformed directives (missing `(...)`, missing
`=resolution`, empty key/resolution, padded whitespace, or invalid
`question_key` characters) fail closed.

```rust
// MARS_DECISION_REF(api.transport=http_v2)
pub fn connect() {}
```

```python
# MARS_DECISION_REF(api.transport=http_v2)
def connect():
    pass
```

Verify citations statically across Git-tracked files (or strict repo-relative
`--paths` targets) in CI, build scripts, or post-work checks:

```bash
mars decision verify --repo .
mars decision verify --repo . --json
mars decision verify --repo . --paths src/api/client.rs src/api/server.rs
mars decision status --repo . --json
```

When a repository contains zero citations and no `DecisionStore`,
`mars decision verify` passes cleanly without creating any state. When one or
more citations exist, a missing store, unknown `question_key`, open/superseded
claim, malformed syntax, stale resolution mismatch, or invalid/missing
`--paths` argument exits non-zero and reports exact repository-relative
`path:line` locations without leaking host paths.

Claim, resolve, reconcile, supersede, and recompute downstream invalidations
(with optional JSON artifact persistence for follow-up candidates and
`RunEscalationLedger` records):

```bash
mars decision claim --repo . \
  --question-key api.transport \
  --question "Which wire transport should API clients use?" \
  --assignment planner-a

mars decision resolve --repo . \
  --question-key api.transport \
  --assignment planner-a \
  --resolution http_v2 \
  --module api

mars decision reconcile --repo . \
  --question-key api.transport \
  --assignment planner-reconcile \
  --resolution grpc_v3 \
  --emit-follow-up-queue .agents/temp/decision-follow-ups.json \
  --emit-escalations .agents/temp/decision-escalations.json \
  --json

mars decision supersede --repo . \
  --question-key api.transport \
  --assignment planner-reconcile \
  --resolution quic_v4 \
  --json

# Read-only recomputation from saved DecisionStore without mutating state:
mars decision invalidations --repo . \
  --question-key api.transport \
  --emit-follow-up-queue .agents/temp/decision-follow-ups.json \
  --emit-escalations .agents/temp/decision-escalations.json \
  --json
```

Omitting `--module`/`--symbol`/`--topic` on `mars decision reconcile` or
`mars decision supersede --resolution <res>` preserves the previous active
record's `DecisionScope`. Resolving, reconciling, or superseding a decision
scans Git-tracked source files citing that `question_key` and emits a bounded
`DecisionPropagationReport` (with explicit `truncated` flags when site, target,
follow-up, or escalation caps apply). If a propagation scan fails after
persisting a decision update, `mars decision invalidations` recomputes the
report and optional follow-up/escalation artifacts cleanly without mutating
store state.
