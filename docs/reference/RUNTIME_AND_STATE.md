# Runtime, State, and Coordination Reference

Detailed runtime reference split from the root [README](../../README.md).

## Implemented CLI and Runtime Surface

The current implementation covers a local-first command-line slice:

- `mars init` initializes a Git repository.
- `mars worktree create <agent-id>` derives the capability-bound repository cleanliness input at command start: creation proceeds only when the primary repository is observed clean, and a dirty primary fails with the required remedy.
- `mars worktree list` lists verified registered agent worktrees. `mars worktree pending` is a strict existing-only authenticated reader: absent state returns an empty list, while transitional or invalid state is refused without creating locks, migrating, scavenging, recovering, or writing.
- `mars worktree remove <agent-id> --force` performs explicitly authorized cleanup of authenticated managed state; non-force removal is temporarily disabled.
- `mars worktree gc` removes clean, inactive managed worktrees while retaining branch refs, protects tracked changes and unapproved untracked-only lanes plus active leases/claims, supports an exact repeatable untracked-path allowlist for reviewed full-lane cleanup, offers a liveness-checked target-only mode that retains lanes and branches, removes retained `target/` build artifacts by default, supports dry-run and max-age/max-count/apparent-byte retention filters, reports estimated reclaimable and reclaimed bytes, and routes unregistered leftover directories through recoverable machine-global quarantine.
- `mars worktree sweep --workspace <path>` discovers both workspace-managed `.mars/worktrees/<repo>` roots and exact repository-local `<repo>/.worktrees` roots, then aggregates the existing per-root GC reports. It is dry-run by default; removal requires `--apply`, an unresolved repository is reported as a typed per-root failure without aborting later roots, and a total discovery miss is reported separately from an inspected root with nothing to reclaim.
- `SyncCoordinator` provides an in-memory exclusive path-claim layer for local agent coordination.
- `mars sync claim <agent-id> <path>...` records durable exclusive path claims.
- `mars sync release <token>` releases one durable claim.
- `mars sync release-agent <agent-id>` releases all claims for an agent.
- `mars sync owner <path>` reports the owner of a path, if one exists.
- `mars sync status` lists active durable claims.
- Remote GitHub CAS coordination is opt-in: without `mars sync coordination configure`, sync claims stay local-only. `mars sync coordination configure <repo-relative-config>` validates live GitHub repository/issue identity and journal-branch protection, then persists a frozen authenticated selection (not raw operator JSON). `mars sync coordination status` is read-only. `mars sync coordination disable` clears the selection and refuses while local claims, pending coordination operations, or remote active owners/reservations exist. Shared-effect journal reconciliation still requires a separate production verifier; configuring remote mode does not enable it.
- `mars repo map` prints a read-only repository file map with coarse file
  categories and Git status while excluding runtime-only `.mars` output and
  local `.agents/temp`, `.agents/storage`, and `.agents/live` coordination data.
- `mars repo map --semantic` builds a bounded, parser-backed semantic map for
  **Rust** (`.rs`), **Python** (`.py`, `.pyi`), **TypeScript/JavaScript**
  (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, including regex literals, JSX
  text in `.tsx`/`.jsx`, and UTF-8-safe string/template escapes), and **Go**
  (`.go`, including UTF-8-safe string/rune escapes), covering modules/packages,
  symbols (functions, classes/structs, methods with receivers,
  interfaces/traits, type aliases, enums, exported consts/vars), impls, imports,
  re-exports, import dependencies, and typed parse/read/unsupported errors while
  enforcing no-follow and file/total byte limits.
- `mars repo map --allow-incomplete` (not with `--semantic`) still prints the
  map when an ordinary repository directory cannot be opened or listed because
  of a permission error: the directory itself is listed, its contents are
  omitted, and the result reports `complete: false` with one
  `permission_denied` warning per unreadable directory. The default map and
  every cleanliness, containment and admission check stay strict.
- `mars repo query symbol <name>` and `mars repo query path <path>` search the semantic map across all adapted languages (Rust, Python, TypeScript/JavaScript, and Go).
- `mars repo query risk --path <path> --json` reports touched symbols, dependency impacts, and impacted files for changed paths across adapted languages (and surfaces typed `unsupported` errors for unadapted languages).
- `mars coord preview/claim/status/release/release-agent` provides standalone
  repo-local semantic intent coordination for paths, modules, and symbols
  without automatic task planning.
- `mars worktree diff` collects a registered agent worktree diff and uses active sync claims when `--claim` is omitted.
- `mars merge preview --json` captures the review artifact required before
  primary-worktree integration. After that complete preview receives authority
  review, `mars merge apply` accepts either the unchanged full preview JSON or an
  extracted one-field `freshness_watermark` JSON object through
  `--reviewed-watermark`; it otherwise refuses before primary mutation. Both
  commands retain the dirty-primary,
  stale-base, unclaimed-edit, candidate-bound validation, and apply-check safety
  reports. Their JSON reports also include advisory semantic classification for
  overlapping symbols, impls, modules, imports, signatures, and dependent files.
  Both commands accept external validation JSON with `--validation-report`;
  `--require-validation` accepts passed reports only when their envelope contains
  the exact current `candidate.validation_binding` (or a passed
  `merge apply --validation-command`).
- After the required preview review, `mars merge apply` with
  `--validation-command <command>` and
  `--reviewed-watermark <unchanged-preview.json>` validates a temporary merged
  candidate before mutating the primary worktree. A command failure or a
  recursive candidate-state change, including an initialized or uninitialized
  submodule change, blocks the apply and leaves the primary worktree unchanged.
- `mars pr preview` checks whether an agent worktree or `--from-branch` task branch is ready to publish without contacting a forge.
- `mars pr publish --forge fake|github` turns a safe agent worktree result into a local agent-worktree commit when validation is not required, or publishes a committed `--from-branch` task branch through the same gates. `--squash-onto <base>` builds a deterministic import commit on a disjoint base lineage, and `--exclude <path>` refuses referenced-but-missing exclusions. Publication re-previews the exact candidate before either emitting a deterministic fake PR URL or, with explicit `--forge github`, publishing an OID-bound remote ref and verifying the resulting GitHub receipt. A durable transaction journal reconciles a lost push or `gh` response when the same command is rerun. With `--require-validation`, publication is a two-stage workflow: commit or preview first, validate that exact binding, then publish with the bound envelope.
- `mars issue preview` redacts issue bodies without creating anything.
- `mars issue create --forge fake|github` creates a deterministic fake issue URL locally or, with explicit `--forge github`, shells out to `gh issue create`.
- `mars feedback --run-id <ID> --forge fake|github` files a redacted defect issue for a failed run. A succeeded run is a no-op. `--dry-run` prints the redacted title, body, and fingerprint without contacting a forge. `--forge fake` reads `.mars/feedback/fake-open-issues.json` when that file is present.
- `mars live status`, `mars live validate`, `mars live apply`,
  `mars live heartbeat`, `mars live release`, and `mars live override-release`
  expose and safely mutate repo-local Markdown claim liveness for active,
  blocked, ready-for-review, handoff, and done work.
- `mars llm providers` and `mars llm prompt-preview` expose the provider-neutral prompt boundary without network calls.

- `mars plan <task-or-plan-file>` normalizes the existing plain-text
  task or JSON plan form, while `mars plan --from-goal <file>`
  explicitly decomposes a high-level goal/spec into a validated full supervisor
  plan.
- `mars run <plan.json>` executes a JSON supervisor plan.
  `mars run --from-goal <file>` decomposes a goal or spec file and executes
  the resulting validated plan through the same live supervisor gates. Optional
  `--role-category` stamps every assignment (and nested worker assignment) as
  `selection_source=operator_override`; omitting it keeps automatic selection
  derived from the plan role. Resume of an existing supervised run refuses a new
  `--role-category`. With `--runtime` omitted, a loadable positional plan uses
  its first assignment's runtime or defaults to Codex. A fresh explicit goal
  run selects its runtime through account-bound intake. Bare
  `mars <instruction>` injects `--runtime codex`. Normalized planning-phase Codex
  children receive a read-only workspace and read-only access to their own Git
  worktree metadata in both the outer systemd containment and inner Codex
  permission profile. Only their exact private final-message staging root is
  writable. Authored plans may declare a terminal `role: "researcher"` with
  explicit `role_category: "read_only_researcher"`. Researcher assignments use
  a distinct `ResearcherReport`, have no nested assignments or mechanical duty,
  and currently require Codex on Linux in a managed read-only worktree in either
  phase. They retain their own model binding (general-judgment minimum), claims,
  scheduling dependencies and parent audit, including subject coverage for a
  successful zero-diff result. Reports must attest read-only execution and no
  further delegation; reported or observed changes are rejected. Other runtimes
  and primary-worktree execution are refused. Codex Researcher command arrays contain
  one string: the exact command submitted to the tool, including its whitespace and
  quoting, without the host-added shell wrapper. MARS decodes one literal
  `/bin/bash -lc` or `/bin/bash -c` wrapper from each correlated native execution;
  unknown wrappers fail closed. Every claim must match a distinct completed execution
  with the same inner command, cwd, status and exit code; every execution must be claimed.
  Claims are never unwrapped, so a claimed `-c` wrapper cannot stand in for native `-lc`.
  Validation entries cite distinct successful command entries with the same command array.
  A typed sharded exploration goal can also generate terminal Researcher or Auditor
  assignments through deterministic lowering. For source packets, an
  operator-authored Researcher assignment
  may declare `"source_inputs": [{"path": "review-packets/source.diff", "sha256": "<64 lowercase hex digits>"}]`.
  These are exact, non-hidden, repo-relative regular files **already present in the selected
  managed snapshot**, not parent-machine paths. Prepare/commit the packet in the chosen
  source snapshot before launching; an untracked packet in a different checkout is unavailable.
  No files are copied automatically and prose paths grant no mounts. At most eight nonempty
  files of 1 MiB each are accepted; duplicate paths, traversal, symlinks, hard-link aliases,
  unknown fields (including writable access), and hash mismatches are refused.
  The parent checks the snapshot, then reads each entire file with the actual read-only child
  confinement profile before provider dispatch and revalidates identity/content before release.
  The probe and target mount private copies of the same verified bytes at each declared path;
  later host-side in-place writes cannot replace the packet visible to the target. A verified,
  quiescent local-only input refusal releases the unused provider reservation as `NotStarted`.
  Unverified helper ownership remains conservative and cannot authorize cleanup or acceptance.
  `researcher_input_receipts` in the private execution artifact record path, SHA256, byte count,
  file identity and profile visibility. Receipts establish preparation only; the Researcher must
  still inspect the substantive source and pass the existing independent acceptance gates.
  A prelaunch refusal has no provider launch evidence; it is not an observed zero-token response.
  Source inputs cannot be declared by nested Workers and do not change credential, network,
  write, delegation or publication authority. Legacy plans without this optional declaration
  retain their behavior; only explicitly declared packets receive this prelaunch guarantee.
  Execution-phase implementation children retain native workspace-write and their
  existing bounded writable Git metadata; the optional app-server duplex
  reviewer is not their release path. Writable access to the
  primary checkout remains fail-closed because Codex cannot force a blocking
  client callback for every in-sandbox action. The command requires
  `--machine-global-config` and
  `--machine-global-runtime-root-id` so private runtime output-staging cleanup
  cannot silently take the unbound deletion bypass. The private staging
  directory is created beneath that exact reviewed runtime root, not an
  independently discovered per-user runtime directory. It still acquires the repository-cleanliness
  capability and creates capability-bound managed child worktrees before that
  safety gate. External child sessions receive the three report contracts as
  individually validated read-only files in both sandbox layers; their schema
  directory and run-artifact parent are not exposed. Parent review-lens
  sessions receive only the auditor contract. The in-process Fake runtime executes the same depth, claim,
  journal, review-lens, economics, KPI, and final primary-integrity gates
  without launching an external executable; its successful output is always
  non-publishable. `mars plan`, `mars status`, and `mars collect` remain available. The
  supervisor scheduler launches opt-in O1 child orchestrators through the
  Codex CLI in isolated child worktrees under an O2 supervisor. Omitting
  `--max-concurrent-children` selects `auto`, which derives entrypoint
  concurrency directly from measured host RAM, file-descriptor, and disk
  capacity (`HostProcessCapacity::supervisor_resources`), bounded on Linux by
  the host's ordinary systemd containment execution slots
  (`available_parallelism`), with no hardcoded 4/8 ceiling; whenever any of
  host memory, FD, or disk cannot be measured (and is not explicitly
  configured), admission fails closed to `host_fallback_children` (default `1`)
  unless `--host-fallback-children` or explicit host capacity inputs are
  supplied. Admission always composes that measured/configured host bound via
  `min(...)` with explicit `--max-concurrent-children`, plan `concurrency.*`,
  `--provider-inflight-limit` (unbounded by default unless explicitly
  configured), and `--quota-config` bounds, and launches hierarchy-ready
  assignments concurrently only while their normalized claim scopes are
  disjoint; `--max-concurrent-children 1` is the explicit serial opt-out.
  Overlapping scopes are never admitted together. A shared run-wide dispatch
  gate bounds ALL concurrent provider processes launched by the run
  (coordinators, continuations, direct and nested Workers, and auditors) within
  the run's resolved bound / measured Linux containment slot bound, noting that
  containment slots remain shared with other concurrent runs by the same user.
  During execution, budget-pressure dynamic fan-out reduction narrows
  concurrency (including the shared run-wide dispatch gate limit) as remaining
  budget tightens, and the swarm-health cascade circuit breaker from Issue #24
  is the admission safety backstop: a trip stops pending admissions and drains
  active assignments without weakening the resource or claim gates. Each child
  is instructed to read `AGENTS.md` and project-local `.agents` guidance before
  acting, never launch terminal worker or researcher assignments itself
  (only MARS launches authored Workers, on its managed parent route),
  preserve the O1/O2 subprocess
  launch boundary of the outer verified MARS sandbox with verified systemd
  cgroup ownership evidence plus the fixed `mars_external_codex` inner
  permission profile, enable goals and multi-agent support only for the
  supervisor role, leave O1/O2 hierarchy and enforced audit gates to MARS/Codex
  CLI subprocess workflows, report peer-O2 escalation candidates instead of
  taking them over, and preserve structured reporting without applying worker
  changes to the primary worktree automatically.
- `mars status` reports durable supervisor run artifact state without
  launching workers or applying changes.
- `mars collect` emits the versioned lifecycle-aware
  `supervisor_collect_report` contract and preserves the same
  no-automatic-primary-apply boundary. Finalized output flattens the complete
  supervisor-final fields for compatibility; active, resumable, uncertain,
  interrupted, and inconsistent-finalized snapshots explicitly advertise
  `final_report_available: false` and use
  `<unavailable-until-finalized>` instead of an empty or invented plan path.
- `mars resume <run-id>` resumes safe finalization from an authenticated
  scheduler checkpoint. When `--continue-approved` launches approved work from
  a paused shared-account run, supply the reviewed `--shared-account-trust FILE`
  again so that new dispatches use the same allowance authority.
- `mars re-audit <source-run-id> <assignment-id>` reruns evidence reporting
  and parent audit for a preserved assignment diff.
- `mars artifacts list/latest/prune` inspects or prunes durable
  supervisor run artifacts.
- `mars consult ask` asks a terminal read-only cross-runtime consultant for
  advisory help, using deterministic fake mode by default or an explicit
  Codex/Claude-compatible executable when selected. Consultant runs write local
  artifacts under `.mars/consult/runs/<run-id>/`: parent-owned files live in
  `trusted/`, while a real external result is isolated under `incoming/`.
- `mars consult artifacts list/latest/prune` inspects or prunes durable
  consultant run artifacts.
- User-directed / out-of-band O2 roots may write durable run state under
  `.mars/o2-autopilot/runs/<run-id>/` (`STATE.tsv`, `HEARTBEAT.tsv`,
  `NEXT_O2_TASKS.tsv`, event streams, and `SUMMARY.md`). The root O2 is
  out-of-band and is not counted against autonomous depth. That path is a
  run store, not a shipped launcher; in-repo agents must not add
  `.agents/scripts/o2-autopilot`.
- `mars <instruction>` sends a bare goal to the same execution pipeline as
  `mars run`. MARS derives the coordination topology from the goal and repository. Use
  `mars -- <instruction>` when its first word matches a subcommand or starts
  with `-`; for example, `mars -- review the parser`. Literal routing starts
  a live supervised run with normal account, model, and admission requirements.
  Explicit subcommands and top-level options keep their normal meaning. Use
  `mars plan` and `mars run` for authored plans or `--from-goal`
  files, and `mars inbox scan/run/status/collect/watch` for the fake-first
  reaction loop. Inbox still uses the autopilot library path; it does not
  restore the retired CLI.
- `mars autopilot plan` and `mars autopilot run` are retired and fail closed
  with `autopilot plan/run is retired; use literal instruction routing: mars
<instruction>`. Remaining query and artifact commands are
  `mars autopilot status/collect` and
  `mars autopilot artifacts list/latest/prune`. Historical reports remain
  under `.mars/autopilot/runs/<run-id>/`. Autopilot never publishes, merges,
  or applies a result to the primary worktree.
- `mars artifacts prune --family <family>` applies one retention policy to any
  authenticated run store, the external O2 driver store, legacy workspace
  inbox runs, or direct `.mars/program-*` logs. Policies can combine count,
  age, and apparent-byte ceilings and always report byte totals.
- `mars review pr <number|url>` emits an independent fake structured review
  report by default, with `ci_reaction_supported=false`.
- `mars inbox scan/run/status/collect/watch` provides a fake-first reaction
  loop for issue intake, pull request review feedback, and failing CI checks,
  converting safe inbox items into Autopilot repair plans without network access
  or automatic merge by default. `inbox run` accepts optional rolling-quota
  ceilings `--max-rolling-tokens`, `--max-rolling-cost-usd`, and
  `--rolling-window-seconds`.
- `mars inbox intake --pr <positive-u64>` invokes the authenticated production
  producer for one exact provider-observed GitHub pull request. The command
  accepts only the PR number, repository path, optional Codex executable, and
  the conventional JSON-output flag; provider and trust evidence are resolved
  internally.
- `mars inbox workspace scan/run/watch` supervises the same inbox loop across
  a workspace JSON of repositories. `scan` reports per-repository intake
  without launching Autopilot; `run` and `watch` execute the same per-repository
  inbox path used by `mars inbox run`.
- `mars inbox artifacts list/latest/prune` inspects or prunes durable inbox run
  artifacts.
- Bounded GitHub PR repair under operator review policy is two-phase: `mars inbox
run` may finish with `awaiting_original_pr_update_grant` after autopilot
  produces a validated candidate **C**, an independent per-feedback disposition
  audit, and durable pending repair artifacts. It does not update the original
  PR or imply feedback is addressed. Phase two is explicit:
  `mars inbox resume-repair --run-id <id> --item-index <n> --grant <file>` loads
  the authenticated pending bundle, applies `mars pr update-existing` with the
  operator grant, observes head **C** on the provider, and advances the
  review-state journal.
- `mars evaluation run` generates deterministic fake model-mix fixture results
  from a versioned manifest and digest-bound plan. `mars evaluation experiment`
  runs the same goal/spec under multiple profiles through isolated Fake
  supervise. `mars evaluation rescore` re-scores a stored results document
  under a named objective profile without overwriting the stored file. Real
  providers remain refused.
- `mars eval-harness run` completes a declared role mix through the local fake
  provider. Version 2 manifests are routed to the Issue #26 v2 operator path;
  `mars eval-harness run-v2` always parses that version-2 manifest schema, and
  the current version-2 run path emits result/schema v3. Result/schema v1 and
  v2 remain historical; v3 was necessary because fully closing the permissive
  v2 schema would be breaking. Real network providers are refused; current v3
  output is not production-eligible.
- `mars optimizer library|preference|replay` inspects the starter policy
  library, operator preference profiles, and stored decision replay snapshots.
  It does not launch supervise or change production model defaults.
- `mars scope serve` is a localhost-only observability backend. `mars scope
event` appends one disclosure-safe external orchestration event. Neither
  command launches supervise or mutates source trees.
- `mars agents list` inspects live MARS-launched agent process records.
  `mars agents stop` stops one unambiguous process or every process in one
  explicitly selected run.
- `mars session start|list|attach|logs|send|pause|resume|stop|reattach` operates
  persistent interactive agent terminals through the tmux `ExecutionBackend`.
  These sessions are uncontained; unmanaged ones are operator tools outside the
  `mars agents` process registry, managed ones (`--role`) register there. See
  [Interactive sessions](../INTERACTIVE_SESSIONS.md).

## External inference through OpenCode

External inference providers default to the account-free OpenCode (`opencode`)
execution harness. Fireworks Nexus requires a Fireworks account and the
`opencode` binary. No OpenCode Zen account or `OPENCODE_API_KEY` is required.

Use `mars account add fireworks-nexus --auth oauth` for managed browser login
through `LoginService`, or import an API key from the environment with
`mars account add fireworks-nexus --auth api-key --api-key-env FIREWORKS_API_KEY`.
The aliases `fireworks` and `nexus` select the same accounts.
MARS observes the coding model catalog and tracks quota through
`nexusPlanUsage` when available. Run `mars account usage fireworks-nexus` for
stored observations or add `--refresh` to request an update.

MARS runs `opencode run --pure` with a `fireworks-ai/<model>` selection and
injects provider routing and permissions through `OPENCODE_CONFIG_CONTENT`.
For host-relayed Lima or VM runs, raw Fireworks credentials stay on the host.
The guest receives only an ephemeral relay token and a loopback relay URL.
For direct local runs, MARS injects only the selected provider's credential into
the scoped OpenCode environment and redacts it from output, as it does for
OpenCode Zen. Fireworks requires no Zen account or `OPENCODE_API_KEY`.

## Live assignment steering

Operators with repository-local owner authority can queue authenticated corrective
input and related steering actions against **registered** in-flight assignments.
The request file must already name the run, assignment, action id, actor, action,
and deadline; the CLI does not invent those fields.

Use the actual run and assignment IDs. Replace the example deadline with the current
Unix millisecond timestamp plus the requested timeout, at most 300,000 milliseconds:

```json
{
  "version": 1,
  "action_id": "act-operator-001",
  "run_id": "run-supervise-001",
  "assignment_id": "task-worker-001",
  "actor": { "kind": "operator", "agent_id": "operator" },
  "action": {
    "type": "inject_corrective_input",
    "message": "Stop editing README.md; finish the CLI wiring only."
  },
  "deadline_unix_ms": 0
}
```

Examples:

```bash
mars steer submit steer-request.json --repo .
mars steer evidence run-supervise-001 --repo . --json
mars steer sweep run-supervise-001 --repo .
```

**Delivered** means the action was authenticated and queued. For Grok ACP corrective
input, **Acknowledged** is recorded after the corrective prompt's correlated terminal
response; task success and model compliance require their own evidence. The CLI does
not print signing keys or MAC material.

Grok ACP sessions launched with lifecycle identity consume corrective input. The
in-process Fake API also supports corrections. Other runtime transports currently
support cancellation without a corrective-input consumer. Cancellation targets
registered child processes across runtimes. Review and merge authority are unchanged.


## Runtime foundations and limitations

The hidden `mars agent run` compatibility command runs a Fake assignment in
an isolated managed worktree. Use `mars run` for the supported runtime and role gates.
Applying collected patches still requires an authorized review of the exact
merge preview.

Semantic maps cover Rust and a bounded Python subset. Semantic merge conflict
classification is advisory, limited by parser coverage, and reports degraded
confidence for unresolved paths; Git safety checks remain authoritative.
Goal/spec planning proposes path and semantic scopes, with path-only fallback
for unsupported languages. Runtime claim gates remain authoritative. Broader
language adapters remain extension work.

Publication remains explicit: the fake forge is deterministic and local-only;
`--forge git` pushes refs without creating PRs or issues; `--forge github`
uses local `git` and `gh`. Push, PR creation, and receipt verification are not
globally atomic; durable receipts support detection and retry reconciliation.
Issue triage metadata remains minimal.

`mars autopilot plan/run` are retired; status, collection, and artifact commands
remain for historical reports. Inbox defaults to fake intake, with GitHub
scanning explicitly selected, and still dispatches work through the Autopilot
library. That supervise-backed path does not apply results to primary, publish,
or merge; legacy forge fields are inert and `auto_merge=true` is recorded with
`auto_merge_performed=false`. Human-reviewed arbitration and explicit merge
preview/apply remain separate commands.

Network-facing LLM behavior must remain opt-in, explicitly approved, and covered
by invariant tests. Default development and tests should run without provider
credentials.

Durable sync state is shared through the Git common metadata directory. Current
claims live in the repository-authenticated `authenticated-claims-state-v1`
snapshot namespace; `claims.json` is retained only as a signed version-3
retirement tombstone that makes legacy version-2 writers fail closed.

## Authenticated state migration and foundations

`mars state migrate --repo . --json` is a non-mutating dry-run for legacy
`maco/state` data. `mars state migrate --repo . --apply --json` is the explicit
offline apply path. Migration refuses active known kernel locks, unexpected
entries, links, non-owner files, oversized state, malformed JSON, or invalid
legacy checksums before changing anything. Apply holds all legacy consumer
locks, hardens the state root to `0700` and files to `0600`, then records
claims, semantic intents, and the optional managed-worktree registry (including
an explicit missing entry) in a signed generation-one manifest. An
owner-private transaction outside the state root makes a crash between chmod
and manifest publication forward-recoverable; ordinary pre-publication errors
restore original modes, and successful apply writes an idempotent audit
receipt.

Checksum-less version-1 `claims.json` has no cryptographic provenance that MARS
can verify. Recover it only after taking the repository offline and independently
verifying both the file's origin and its exact bytes. The digest pins the
operator-reviewed bytes; it does not authenticate who created them or make
untrusted claims trustworthy. MARS still validates the strict claims-v1
structure and repository-relative paths, rejects a digest mismatch, and records
the operator-attested unauthenticated-import provenance in the signed migration
manifest.

### Offline recovery for an unanchored claims journal

Use the [full offline recovery procedure](../STATE_RECOVERY.md#offline-recovery-for-an-unanchored-claims-journal)
only when the reviewed current development binary reports an authenticated
claims physical journal not anchored by any signed logical state and the
legacy `claims.json` is checksum-less version-1 state independently reviewed
by the operator. Every MARS writer must remain stopped and unable to restart
throughout recovery. Other inventory, authentication, rollback, or incomplete
initialization errors are outside this procedure.

The first open of each migrated claims, semantic-intent, or managed-worktree
consumer performs a recoverable retirement transaction while holding its
legacy kernel lock. It copies the exact signed-manifest legacy bytes into a
bounded owner-private sidecar, binds both original and sidecar identities and
digests in an HMAC intent, atomically replaces the legacy filename with a
pending version-3 tombstone, publishes the full authenticated snapshot, and
then activates the tombstone and removes the sidecar. Crashes before the
tombstone leave only the old state; crashes after it recover forward from the
signed sidecar, while old writers always reject version 3. Migration dry-run
and repeated apply verify the original signed manifest entry, active tombstone,
exact authenticated snapshot locator, every held legacy consumer lock, and the
identity-bound transaction root before and after producing a result, without
adopting a tombstone on first use.

The typed authenticated-state foundation uses immutable HMAC-chained journals,
signed atomic heads, and full-lifecycle instance locks. Snapshot stores add a
signed stable locator containing the active journal identity, absolute
generation and token, and retained prior terminal anchors. Rollover publishes a
signed prepared intent before its candidate journal can exist, publishes and
authenticates the replacement generation, then atomically switches that
locator. A bounded physical-journal inventory rejects a signed old-locator
replay that leaves newer evidence present; a prepared pre-switch crash either
recovers forward from the bound candidate or leaves the old locator
authoritative. Old journals remain present and are verified on open. A missing
locator, a substituted or deleted retained journal, an unbound physical
journal, or locator replay beyond the single-record crash window fails closed.
Snapshot inventory is namespace-wide: every signed logical locator and pending
initialization/rollover intent contributes to one bounded union of physical
journals. Namespace-specific quotas bound logical stores, total root entries,
and retained physical journals; the external-effect namespace permits 4,096
logical source-action stores within its larger finite root budget. Capacity is
checked before a new logical store or rollover candidate is created. Reaching a
quota fails closed and requires operator archival or other explicit manual
intervention; MARS does not auto-delete exactly-once receipts or retry the
external effect to recover capacity.
Managed-worktree snapshots retain only active incarnations. Retired nonce lease
files are queued with signed inode identities and scavenged only after an
exclusive lock proves them inactive; active, foreign, or rebound lease paths
are never unlinked. Effect WALs likewise publish a durable
`planned` record before returning to a caller and require the ordered
`planned -> started -> observed -> completed` reconciliation sequence.

Every authenticated namespace must be registered in the first-key consumer
registry before it can be created. The entire sensitive state root must also be
masked from every untrusted child process; authentication does not compensate
for exposing its key. Local HMAC evidence detects partial mutation and rollback
relative to retained current evidence, but no local design without an external
monotonic anchor can detect a coherent restoration of every artifact needed to
form an older mutually consistent namespace (its locator, tombstone, journals,
heads, and transaction evidence), or restoration of an older key/epoch and all
state authenticated by it as one whole snapshot.

## Semantic coordination

Semantic coordination adds a typed blackboard of structured intents, not
free-form agent chat. Durable semantic state is repo-local in the Git common
metadata directory's `authenticated-semantic-state-v1` snapshot namespace, so
the primary worktree and linked agent worktrees see the same planning state.
The legacy `semantic_intents.json` pathname is only the signed retirement
tombstone.

Hard path claims remain the write boundary. Semantic intents sit earlier in the
workflow as a planning and coordination layer: blocking conflicts can prevent an
intent from being claimed, while advisory conflicts can warn about likely
overlap without reserving files. Built-in semantic analysis and strictly
language-aware symbol-level merge conflict classification cover Rust, Python,
TypeScript/JavaScript, and Go (so language-specific syntax such as Rust
`#[...]` attributes, TypeScript `#private` fields, and Go `return "..."`
statements are never misclassified as `ImportOnly`, while unadapted source
languages emit typed `unsupported` diagnostics rather than failing the scan).

```bash
mars coord preview agent-a --path crates/mars/src/lib.rs --symbol WorktreeManager --repo . --json
mars coord claim agent-a --path crates/mars/src/lib.rs --module crate::worktree --repo . --json
mars coord status --repo . --json
mars coord release <token> --repo . --json
mars coord release-agent agent-a --repo . --json
```

Orchestration opts in with `--semantic-coordination off|warn|block`; the
default is `off`.

Orchestration commands, validation commands, and opt-in provider-proposed shell
commands are trusted local shell commands. `mars` isolates work with Git
worktrees and path-claim checks, but it is not an OS or filesystem sandbox.
Path claims enforce Git-visible repository changes; they do not prevent a
trusted command from reading or writing arbitrary local filesystem paths.

File-backed CLI inputs are opened as bounded regular files without following
links in any path component. Multiply linked files, special files, and inputs
that exceed their command-specific size or structural limits are refused before
worktrees, claims, or run artifacts are created. Repository discovery for task
planning, prompt excerpts, repository maps, and Autopilot dirty-state checks is
also depth-, entry-, path-, byte-, and time-bounded. Prompt excerpt paths must
be repository-relative; a missing path or directory may still be named as a
claim scope, but neither is read as prompt content.

## Machine-global claims and recoverable retention

`mars machine-global` coordinates paths outside Git repositories without making
arbitrary absolute paths claimable. Every invocation requires an explicit
`--config` file; MARS never infers a root from `HOME`, repository location,
pathname spelling, or process environment. The config file is bounded, strict
version-1 JSON opened without following links in any path component. Its own
path, `state_root`, and every declared root must be existing, exact canonical
absolute paths. The config file itself must be a current-user-owned,
single-link regular file that is not group- or world-writable. `state_root`
must be an owner-private `0700` directory and must not intersect a declared
root. Declared roots may not overlap one another. Unknown fields, `.` or `..`
components, symbolic links, non-canonical spellings, and changed root
identities fail closed. On Linux, the state root and every declared root are
also bound to their `statx` mount id. Duplicate filesystem identities are
rejected. Two configured paths on the same device but different mounts are
rejected conservatively as possible bind aliases; paths on one mount retain the
component-aware overlap check. An existing coordinate whose parent or leaf
crosses away from its declared root's mount is refused.

```json
{
  "version": 1,
  "state_root": "/srv/mars-machine-global-state",
  "roots": [
    {
      "id": "runtime-sessions",
      "path": "/run/user/1000/mars/runtime-sessions",
      "protected_paths": [
        {
          "coordinate": {
            "root_id": "runtime-sessions",
            "relative": "active"
          },
          "retryability": "not_retryable"
        }
      ],
      "quarantine_grace_seconds": 86400
    }
  ]
}
```

The config is the reviewed authority ceiling. Commands carry a root id and a
strict root-relative path. Privacy-safe structured success, status, and typed
denial JSON omits configured absolute roots; local diagnostic errors may
identify a configured path for operator repair. Containment uses path
components, so `state` does not contain `state-backup`. An absolute value
supplied to retention `--path` is refused as an undeclared destructive target
and its `GateDenial` contains only a fingerprint. Claim conflicts and
destructive intersections report privacy-safe root-id-relative coordinates. A
denied `--json` command emits the typed `GateDenial` object on standard output
and exits unsuccessfully.

```bash
mars machine-global claim repair-agent \
  --root-id runtime-sessions \
  --path active/session-42 \
  --correlation repair-42 \
  --config /etc/mars/machine-global.json \
  --json

mars machine-global owner \
  --root-id runtime-sessions \
  --path active/session-42/cache \
  --config /etc/mars/machine-global.json \
  --json

mars machine-global status \
  --config /etc/mars/machine-global.json \
  --json

mars machine-global release repair-agent <claim-token> \
  --config /etc/mars/machine-global.json \
  --json
```

Successful claim output contains a random bearer token needed for release.
`status` and `owner` deliberately return redacted claim summaries without
tokens. Keep the config bytes stable while durable state exists: changing the
reviewed config causes the store to refuse reinterpretation of existing state.
Independent repositories coordinate when they use the same config and
`state_root`. The owner-private state envelope checksum detects accidental or
partial corruption; it is not authentication against a hostile same-UID
process that can rewrite the state and checksum coherently.

Retention accepts the complete target set up front and checks every source and
hidden quarantine sibling against active claims, configured protected paths,
and other active retention reservations before the first rename. Current
retention targets are existing directories on Linux. Each accepted target is
atomically renamed beside its original pathname to a hidden
`.mars-quarantine-v1-*` sibling, which keeps the move on the same filesystem.
The returned operation records the root-relative source, hidden sibling name,
deterministic `.mars-delete-v2-*` purge-cleanup sibling, inode identity,
quarantine time, purge deadline, and a random operation token. The source,
quarantine, and cleanup coordinates are all reserved and preflighted. Status
reports omit the token.

```bash
mars machine-global retention quarantine cleanup-agent \
  --root-id runtime-sessions \
  --path expired/session-17 \
  --path expired/session-18 \
  --correlation retention-2026-07-30 \
  --config /etc/mars/machine-global.json \
  --json

mars machine-global retention restore cleanup-agent <operation-id> \
  --correlation restore-session-17 \
  --config /etc/mars/machine-global.json \
  --json

mars machine-global retention purge cleanup-agent <operation-id> \
  --token <operation-token> \
  --correlation purge-session-17 \
  --config /etc/mars/machine-global.json \
  --json
```

Restore uses an atomic no-replace rename and refuses an occupied or rebound
original path. Restore intentionally requires the recorded owner but not the
purge bearer token, so an operator can recover after a crash that occurred
before the token was returned; the full live-claim and protected-path preflight
still applies. Purge requires the operation owner and bearer token, uses MARS's
trusted system clock, refuses before the configured positive grace period, and
reruns the complete claim/protected-path preflight before permanent removal.
Purge completes a mount-confined link/special-file audit while the tree still
has its restorable quarantine name. It then moves the tree to its recorded
cleanup sibling, repeats the identity- and mount-confined audit, and only then
deletes the verified tree. Resuming an already-renamed cleanup residue starts
with the same audit at that cleanup name. If a quarantine or cleanup pathname
is unavailable, collides, cannot be renamed, is full, or cannot be safely
inspected, the operation fails closed. MARS never falls back to direct deletion
or a cross-filesystem copy. A multi-target I/O failure can leave an explicitly
recorded partially quarantined operation. Quarantine does not resume such an
operation: restore it to a consistent source layout, then start a fresh
quarantine attempt.

### Cooperative enforcement and known bypasses

Machine-global enforcement is cooperative. A destructive path is protected only when
the caller opens the same reviewed configuration and state root, declares the target
under the correct root ID, and performs the mutation through the gate. This is not
syscall interposition and is not a host-wide guarantee: a hand-run shell command, a
directly launched agent, or an arbitrary child process can still modify or delete data
without consulting MARS.

`merge arbitrate` requires `--machine-global-config` and
`--machine-global-runtime-root-id`. Its external-agent output staging cleanup is routed
through the machine-global gate. An intersecting active claim produces the existing
typed `GateDenial`, leaves the staging directory in place, and makes the run
non-publishable. An allowed cleanup is quarantined; the public run record carries only
the retention operation ID, while the purge token remains in a mode-0600 private
receipt beside the JSON log. This is a launch-time obligation for that orchestrator
path, not protection against commands launched outside it.

`run` requires the same `--machine-global-config` and
`--machine-global-runtime-root-id` pair. Every child-orchestrator launch and every
parent acceptance-auditor review-lens launch carries that binding to its private
output-staging cleanup. Missing programmatic bindings fail before verified dispatch;
the CLI rejects missing or partial pairs. Cleanup denials remain typed `GateDenial`
values and preserve the staged directory. Nested workers and the child-side advisory
auditor run inside the enclosing child session rather than as separate host
`ExternalAgentCommand` launches, so the child-orchestrator staging gate covers that
session's host output staging.

`worktree gc` accepts `--machine-global-config`,
`--machine-global-worktree-root-id`, and `--machine-global-correlation` as one
all-or-none binding. A destructive run that discovers unregistered directories refuses
before touching those directories when the binding is absent. With the binding, GC
collects the complete orphan set and sends it through one machine-global quarantine
preflight before the first directory moves. A denial leaves every orphan in place and
is returned in the existing typed `GateDenial` envelope. The GC report carries the
public retention operation ID only; it does not serialize the bearer purge token.

The audit was performed from mutation sinks outward, rather than from cleanup command
names inward. It enumerated direct filesystem removal, descriptor-relative unlink,
rename/replacement, truncating/open-for-write operations, the safe-state recursive
removal and quarantine wrappers, Git worktree/reference mutation, spawned command or
systemd cleanup, explicit Rust `Drop` implementations, and dependency-owned RAII
destructors such as `tempfile::TempDir`. Each production caller's target was then
traced to one of:
repository worktree, separate Git common directory, managed external worktree root,
private runtime/temp root, user-selected output root, or machine-global state/config
root. Finally, CLI path-bearing arguments and generic child-process destinations were
cross-checked against that sink inventory. Test-only mutation fixtures were excluded
only after locating their enclosing test module, rather than by filename or keyword.

The current cleanup/retention audit is:

| Path                                                                                                                                                            | Gate status                              | Reason and attribution boundary                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Unregistered direct-child directories found by `worktree gc`                                                                                                    | Routed                                   | These may be nonempty arbitrary external directories and therefore match the destructive incident shape; treating routing as optional would be unjustified. GC requires an explicit reviewed binding when such targets exist, preflights the complete orphan set, quarantines allowed targets, and reports a typed denial plus logical actor `mars-worktree-gc` when refused.                                                                                                                                                                                                                                                                                                                                                                                              |
| Pre-worktree final reservation and staging setup rollback/recovery/finalization                                                                                 | Known transactional bypass, attributed   | These paths exist before the child is a repository worktree, but they are not adopted retention targets: MARS creates the exclusive reservation and authenticated create intent, binds the exact inode, removes only a still-empty reservation/staging root, and preserves changed, nonempty, or unbound paths for manual recovery. Final replacement accepts only the verified clean staged worktree. Routing these transaction-internal names into retention quarantine would break the idempotent create protocol rather than protect pre-existing data. While retained, the authenticated operation records agent, phase, root/path identity, and branch; each direct mutation also emits its fixed operation label with `process_attribution=not_process_observable`. |
| Machine-global state-root lock/state/temp maintenance                                                                                                           | Known infrastructure bypass              | The state root is deliberately disjoint from declared data roots: the gate must lock and replace its own bounded authenticated state before it can evaluate a claim, so recursively gating that state is ill-founded. State writes and temp cleanup are identity-bound, bounded, and lock-fenced. The fixed private state root and filenames identify the machine-global subsystem, but successful bootstrap/temp cleanup is not durably process-observable. Retention purge is not included in this bypass: it rechecks the gate and retains its owner, operation ID, coordinates, identities, and final `purged` phase.                                                                                                                                                  |
| External-agent output staging used by `merge arbitrate` or `run`                                                                                      | Routed                                   | Creation resolves the explicitly declared root ID first and places the private staging directory beneath that exact reviewed machine-global runtime root. Cleanup revalidates the same directory/root binding. Supervise applies the binding to child-orchestrator and parent review-lens auditor launches; review-lens temporary Git workspaces therefore reach this same runtime-staging cleanup path. Refusals use `GateDenial`; allowed operations use the existing retention record.                                                                                                                                                                                                                                                                                  |
| Parent review-lens isolated Git workspaces under `/tmp/mars-review-lens-*`                                                                                      | Known process-owned ephemeral bypass     | `tempfile` creates an unpredictable, exclusively owned directory for one lens; no operator, sibling agent, or caller supplies or adopts its path. `TempDir::drop` recursively removes that leaf, so this is a distinct deletion from the routed `/run/user/<uid>` output staging. Its hazard is materially weaker than shared staging, while routing it through the runtime-root binding would misrepresent an independently created `/tmp` leaf as part of that reviewed root. The supervisor run and lens identity provide logical context while their artifacts remain, but successful `Drop` cleanup is not durably process-observable. Any change that accepts a caller path or permits adoption must route the cleanup instead of relying on this exception.         |
| External-agent output staging used without a machine-global binding by other entrypoints                                                                        | Known bypass, attributed                 | `run` and `merge arbitrate` do not take this path. For callers that genuinely lack a reviewed binding, completed cleanup records `actor=mars-external-agent`, `operation=delete_private_output_staging`, the reason, and `process_attribution=not_process_observable` in the serialized run; early `Drop` cleanup emits the same actor/operation marker before deletion. This identifies the cooperative bypass without claiming process-level observation.                                                                                                                                                                                                                                                                                                      |
| External-agent staging setup rollback                                                                                                                           | Known empty-directory bypass, attributed | If exclusive output reservation fails, setup emits `actor=mars-external-agent`, `operation=delete_empty_output_staging_setup_rollback`, and `process_attribution=not_process_observable` before removing only the newly created, still-empty staging directory. No external data was accepted into that directory.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Bounded worktree-status crash scavenging under `/tmp/mars-worktree-status-<uid>`                                                                                | Known bypass                             | It removes only identity-bound, bounded files from MARS's per-user status root, but no reviewed root configuration is available at that call site. The call site and per-user root identify the subsystem; the deleting process is not durably observed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Merge private-runtime orphan scavenging and close cleanup under `/run/user/<uid>` or `/tmp/mars-runtime-<uid>`                                                  | Known bypass                             | Runtime teardown and orphan recovery must also work before a repository/configuration is available. Owner records carry PID, process start time, boot ID, and runtime kind while present, but successful deletion removes those records; this is not durable deletion attribution.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Orchestrator cleanup of user-selected `--patch-dir` and `--checkpoint-dir` reservations                                                                         | Known bypass                             | Exclusive leaf reservation prevents overwrite, but cleanup is still direct because these optional roots are not declared machine-global roots. The enclosing run, agent, and reservation identify the logical actor while present; process-level deletion attribution is not durable.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Reviewer program/view cleanup in the private runtime root                                                                                                       | Known bypass                             | These are current-run private runtime files and cleanup must work without a reviewed machine-global configuration. The run/reviewer context identifies the logical actor while records remain; successful `Drop` cleanup is not durably attributed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Process-runner and pinned-exec systemd unit/runtime/descriptor cleanup                                                                                          | Known bypass                             | systemd can remove `RuntimeDirectory` content outside the Rust cleanup path, so the machine-global API cannot wrap every deletion without changing the runtime ceiling. Unit, runtime, and actor metadata provide operational context, not universal process-observable attribution.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Publication secret-buffer zeroing in the private runtime root                                                                                                   | Known intentional overwrite              | The overwrite is identity-checked secret erasure, not retention. Publication/run context identifies the logical actor, but the erasure is not process-observable after the fact.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Repository Git-common maintenance: authenticated snapshots, state migration/journals and effect ledgers, repository lock records, and managed-worktree metadata | Known bypass                             | A separate Git directory can place this authenticated repository state physically outside a worktree. Cleanup and overwrite are bounded to identity-checked leaves under repository-bound locks, but these paths must also work before a machine-global config is supplied. Signed intents, journals, repository identity, and run/operation IDs provide logical attribution where retained; successful temp/intent cleanup is not durable process attribution.                                                                                                                                                                                                                                                                                                            |
| Process-runner tee destinations                                                                                                                                 | Conditional capability surface           | Current production callers use repository/run-local destinations. Any future caller that supplies an external destination must route it through the gate or add it here as a reasoned, attributable bypass.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |

Repository-local retention is outside this machine-global audit: artifact pruning under
`.mars`, live-claim cleanup under `.agents`, supervise reporting artifacts, and deletion
of a managed worktree's own files operate inside a repository worktree. Git-common
metadata for those operations is covered separately above because it may use a separate
Git directory.

The retention API currently supports directory retention only on Linux. Coordinate
comparison assumes case-sensitive filesystem spelling; case-insensitive or casefolded
alias behavior is not established as supported, so such roots should not be declared.
The mount policy is intentionally conservative and does not claim to detect every
conceivable physical alias.

Default linked worktrees are created inside the repository at the stable path
`.mars/worktrees/<sanitized-repo-name>/<agent-id>`. This keeps generated lanes and
their Cargo config in the existing runtime-owned area without exempting manual
`.worktrees` content from primary integrity checks. An explicit `--worktree-root`
still overrides the root. Implicit default creation registers only
`/.mars/worktrees/<sanitized-repo-name>/` in checkout-local Git `info/exclude`
before creating lanes. Conflicting operator negations and unadmitted local Git
config indirection are refused without changing the exclude file. Explicit
`--worktree-root` paths remain caller-controlled and receive no automatic ignore.
Existing lanes are not moved or migrated: to keep creating lanes in the old
layout, pass `--worktree-root ../.mars/worktrees/<repo-name>` with the original
sanitized repository group name. Pass that same root to GC or lifecycle commands
when selecting the old root explicitly. Without an explicit root, GC still
considers authenticated registered lanes across roots, but searches for
unregistered leftovers only under the new default. Completed task branches can be
cleaned with `mars worktree gc`; branch refs remain available for later
recreation, while dirty, claimed, or leased worktrees are left in place.

## Local Artifact Boundaries

Runtime artifacts are local operator evidence, not source files. Autopilot,
inbox, and supervisor runs write under `.mars/.../runs/<run-id>/`; generated run
ids are collision checked, and an explicit `--run-id` is refused when that run
directory already exists. Use each command family's nested artifact helpers to
inspect or prune that family's run directories:

```bash
cargo run -- autopilot artifacts list --repo . --json
cargo run -- autopilot artifacts latest --repo . --json
cargo run -- autopilot artifacts prune --repo . --keep 10 \
  --max-age-seconds 2592000 --max-total-bytes 2147483648 \
  --unfinalized-grace-seconds 604800 --dry-run --json
cargo run -- inbox artifacts list --repo . --json
cargo run -- artifacts latest --repo . --json
cargo run -- consult artifacts list --repo . --json
```

The repository-level command reaches stores that have no nested producer
command. Its accepted families and roots are:

| `--family`        | retained items                                                 |
| ----------------- | -------------------------------------------------------------- |
| `autopilot`       | `.mars/autopilot/runs/<run-id>`                                |
| `consult`         | `.mars/consult/runs/<run-id>`                                  |
| `inbox`           | `.mars/inbox/runs/<run-id>`                                    |
| `supervise`       | `.mars/o2/runs/<run-id>`                                       |
| `o2-autopilot`    | `.mars/o2-autopilot/runs/<run-id>`                             |
| `inbox-workspace` | `.mars/inbox-workspace/runs/<run-id>` legacy residue           |
| `program`         | each direct `.mars/program-*` directory, including its `logs/` |

For example, preview program-log retention without touching the real store:

```bash
cargo run -- artifacts prune --family program --repo . --keep 3 \
  --max-age-seconds 2592000 --max-total-bytes 1073741824 \
  --unfinalized-grace-seconds 604800 \
  --acknowledge-external-writers-stopped --dry-run --json
```

Count, age, total-byte, and unfinalized-grace ceilings are independent
maximums: an item is a candidate when any applicable ceiling is exceeded.
Thus an abandoned unfinalized run expires after its grace even when fewer than
`--keep` runs exist. Ordering uses the newest bounded descendant activity time,
so appends to an active transcript refresh its age. `--max-total-bytes` counts
apparent regular-file bytes; the JSON report
includes per-item `bytes`, `age_seconds`, and `selected_by`, plus
`scanned_bytes`, inventory-snapshot `retained_bytes`, planned
`projected_retained_bytes`, `would_reclaim_bytes` for dry-run, and actual
`reclaimed_bytes` for apply. Refused trees may change concurrently after their
snapshot, so these are not filesystem quota measurements. A dry-run never
counts planned deletion as actual reclamation.

Fresh marker-missing runs are pinned for `--unfinalized-grace-seconds` (seven
days by default). A held authenticated writer lock also pins a run regardless
of age. Once a marker-missing run is both selected, older than the grace, and
idle, retention rechecks its identity, byte count, activity, and finalization
state before using the same identity-bound quarantine and no-follow deletion
path as finalized runs. A present but invalid finalization marker remains
refused unless `--reclaim-unverifiable` explicitly puts it under the same
grace, idle-lock, identity, activity, and state rechecks. This opt-in bounds
abandoned corrupt runs without silently treating damaged evidence as a normal
crash. External and legacy stores have no cooperative writer lock, so both
dry-run and apply refuse their candidates unless
`--acknowledge-external-writers-stopped` is supplied. That acknowledgement,
the grace, and refreshed descendant activity form the active-run boundary;
the acknowledgement must not be supplied while a same-UID writer can mutate
the store. Marker-missing legacy runs inside authenticated roots also require
this acknowledgement when their cooperative writer lock file is absent.

Retention deliberately does not compress transcripts in this version. A
finalized authenticated file is immutable because its exact path, length, and
digest are covered by the finalization MAC; rewriting it as gzip would destroy
the evidence contract. External journals can still be append targets and have
no common rotation handshake. The report therefore records
`compression_strategy: none_requires_writer_migration`, counts
`compressible_log_bytes`, and reports `compressed_bytes: 0`. Compression needs
a writer-side, crash-safe format migration rather than an in-place prune
rewrite. The reusable `ArtifactRetentionPolicy`, `prune_runs_with_policy`, and
`prune_artifacts_with_policy` APIs are consumed by the opt-in worktree lifecycle
scheduler described below. Its aggregate dry-run reports artifact and worktree
reclamation together before either store is changed.

## Cross-runtime consultant

`mars consult ask` is a read-only second-opinion path for stuck agents. It does
not create worktrees, claim paths, apply patches, or mutate repository files.
The fake runtime is the default and needs no network or external binaries:

```bash
cargo run -- consult ask \
  --repo . \
  --question "Why is this validation failing after the worker change?" \
  --context-path README.md \
  --json
```

Real runtime adapters are explicit and local-process only. Codex consultant
mode uses a read-only sandbox and does not enable goals or multi-agent worker
delegation:

```bash
cargo run -- consult ask \
  --repo . \
  --runtime codex \
  --consultant-bin codex \
  --question-file consult-question.md \
  --context-path crates/mars/src/supervise.rs \
  --json
```

Claude consultant mode is currently refused before launch because MARS cannot
enforce an equivalent inner read-only permission contract. Supplying an
executable does not weaken that refusal. Selecting `runtime: claude-code`
on a supervise assignment is accepted, but writable
managed-worktree launch stays refused under their current capability values
because release requires verified native side-effect confinement. Writable
primary-worktree release uses the separate
`blocking_pre_action_callback == All` gate. The command form below demonstrates
the expected fail-closed consultant response; it does not launch Claude.

For `runtime: gemini-cli`, the pinned 0.41.2 managed bridge can bind complete
response usage and served model through private supervisor observations.
Completion refuses missing/partial counters, missing model, model fallback or
mismatch, and unsupported effort requests because this model-only bootstrap
does not apply an explicit thinking setting.
Partial released runs retain known token lower bounds; worker logs and terminal
JSON cannot establish usage or identity. Real substantive route qualification
and independent acceptance remain required. See the
[Gemini managed contract](../../crates/mars/src/runtime_adapter/gemini_managed_bootstrap.md).

```bash
cargo run -- consult ask \
  --repo . \
  --runtime claude \
  --consultant-bin claude \
  --question "What narrow fix should I inspect next?" \
  --context-path crates/mars/tests/supervise_cli.rs \
  --json
```

For execution-phase Codex launches in a managed linked worktree, MARS grants
read-write access only to that worktree's own per-worktree Git directory.
Planning-phase launches bind that same directory read-only. The common Git
allowlist is read-only: `objects/`, `refs/`, `config`, `packed-refs`,
`info/exclude`, and optional `shallow`. The primary `HEAD`, `index`, and
`config.worktree`, MARS common state, and peer worktree entries are not exposed.
The same exact allowlist applies to the outer process confinement and the inner
Codex filesystem policy; primary merge, apply, and publish gates remain in force.

Launch fails closed when Git markers or allowlisted metadata contain symlinks,
hard-link aliases, special files, or object alternates. Recreate the launch
repository with `git clone --no-hardlinks` and without `--reference` before
retrying; MARS does not repack the primary repository as remediation.

Consultant advice is advisory evidence only. It does not override project
rules, assigned ownership, validation requirements, review gates, or merge
gates.

Durable project guidance under `.agents/docs`, `.agents/skills`, and
`.agents/workflows` may appear in repository maps. Local-only agent scratch
state under `.agents/temp`, `.agents/storage`, and `.agents/live` is excluded
from repository maps, semantic maps, and task-path proposal helpers.

## Contract-first run state

A validated `contract_first` plan section binds the freeze assignment, frozen
paths and executable checks for both waves. A finalized pre-work verification
decision can use these plan-owned commands as the declared verification path.
Acceptance still requires supervisor-observed execution and an identical
candidate binding afterward.

`reports/contract-freeze.json` records the primary HEAD, reviewed tree and
patch binding, frozen commit, and paths. The frozen commit lives in the
repository object database. Managed implementation branches retain the
commit through their creation OID and carry a frozen-base binding in the
authenticated management registry. Ordinary `RunRetirement` removes eligible
lane branches and registry records, leaving no extra snapshot ref to clean up.
Dirty or otherwise ineligible lanes retain their branch under the usual
retirement rules.

Merge preview verifies the worktree is still at its frozen commit and the
primary HEAD descends from the original base. It requires exact tree entries
for frozen paths and for paths changed by the lane, then captures a projected
candidate tree against the current primary HEAD. The normal freshness and
review checks bind that HEAD, the lane's HEAD and the resulting diff.

An approved revision persists the existing `assignments/plan-revision-<N>.json`
before dispatch. Upon acceptance, `reports/contract-refreeze-<N>.json` records
the new tree and the prior freeze as its source base. The registry marks lanes
from the prior freeze superseded, and merge preview refuses those lanes.
Their evidence cannot establish publication readiness for the revision.
The schema contracts are `schemas/contract-first-v1.schema.json` and
`schemas/contract-freeze-v1.schema.json`.

## Sharded exploration evidence

A `sharded_exploration` goal is lowered before provider planning. The
`--shard-preview` option on `mars plan --from-goal` emits a deterministic
portable manifest. Its content address covers the exact file, blob, and selected symbol
identities, pinned snapshot, limits, resolved strategy, ordered shard IDs,
and goal. A plan load with repository context re-enumerates the manifest from
Git. Launch requires the pinned commit at HEAD and the usual clean managed
worktree admission. Snapshot and comparison commits require 40-character
hexadecimal SHA-1 OIDs. Enumeration is bounded to 100,000 Git tree entries
and 64 MiB of candidate blob data across the run. Per-shard limits include
8 KiB of combined path and symbol text and 128 symbol identities.
The scheduler records a repository-keyed HMAC over the
run ID and manifest in the private `assignments/shard-manifest.json` artifact.
The normalized plan digest also binds the manifest in the authenticated
scheduler checkpoint.

`shard_coverage` in the supervisor final and collect reports binds the
manifest digest and lists each shard as `accepted`, `rejected`, `incomplete`,
or `unexecuted`. Missing read evidence, mismatched scope, changed files,
and missing or non-accepting review-lens aggregates prevent complete coverage.
Resume and operator-rejection finalization recompute coverage using the
authenticated manifest and retained shard evidence. The reducer normalizes
repo-relative finding locations, sorts by severity, path list, and message,
and deduplicates exact findings. Incomplete waves yield an empty reduced
findings list and an unsuccessful run. Repository shard targets are separate
from operator-supplied `source_inputs` packets.

## Authenticated design decisions and source-code citations

Repository-wide architectural design decisions are persisted in the
Git-common `authenticated-decision-registry-v1` snapshot namespace via
`DecisionStore`, shared across primary and linked agent worktrees. Contradictory
resolutions over overlapping `DecisionScope` keys fail closed before persist.
Open claims enforce owning-assignment checks across `resolve_claim`,
`supersede_claim`, `reconcile_decision`, and `supersede_decision`, and
reconciling or superseding an active record without explicit scope flags
preserves its previous `DecisionScope`.

Beyond plan-time (`decision_refs`) and merge-arbitration checks, source files
may embed machine-checkable citations in comments using
`MARS_DECISION_REF(question_key=resolution)`. The static scanner
(`scan_source_decision_citations` / `verify_source_decision_citations`) enforces
MARS's bounded, streaming, no-follow file-reading invariants:

- Full repository scans enumerate Git-tracked regular files from the repository
  index when present (falling back to a descriptor-bound no-follow directory
  walk on empty-index/non-Git directories), so untracked build output is not
  read while legitimate nested tracked directories such as `src/target/` remain
  scanned.
- Every path component is opened without following symlinks (`O_NOFOLLOW` /
  descriptor checks); explicit CLI `--paths` entries are validated strictly
  (missing, root-ignored, or symlinked targets/parents fail closed), while
  post-work candidate diff verification uses `ScanFilterPolicy::AllowDeleted`
  so deleted files in a diff do not trigger false failures.
- Binary/non-UTF-8 files (detected via NUL bytes or invalid UTF-8) and symlinks
  are skipped without following links. Text files are read through a streaming
  line reader bounded at 64 KiB per line, 16 MiB per text file, 256 MiB total
  text bytes, 32,768 files, directory depth 64, and 4,096 parsed citations;
  exceeding any bound fails closed rather than silently skipping large source
  files.
- All verification failures and invalidation reports emit normalized
  repository-relative paths and 1-based line numbers, never absolute host paths.
- Repositories with zero citations and no `DecisionStore` pass cleanly without
  creating store state; missing store state when citations exist fails closed.

### Post-work verification integration

`post_work_verification::check_candidate` automatically verifies
`MARS_DECISION_REF(question_key=resolution)` citations across every modified or
added file in an execution candidate's worktree (both with and without a
deferred post-work verification contract) against the repository's
authenticated `DecisionStore`. Any malformed, unresolved, unknown, or stale
citation rejects the candidate before parent review. `mars decision verify`
(with worktree-bounded `--repo` and existing non-symlink `--paths` options) is
also recognized as a deterministic verification check command in post-work
verification.

### Downstream invalidation propagation and recovery

When an existing decision is resolved, reconciled, or superseded through
`DecisionStore` (`resolve_claim_with_propagation`, `reconcile_decision`,
`supersede_decision`) or the CLI (`mars decision resolve` / `reconcile` /
`supersede`), MARS scans Git-tracked regular files for citations of that
`question_key` whose resolution is now stale (or all citations when superseded
without replacement) and emits a `DecisionPropagationReport` containing:

- A bounded `DecisionInvalidationReport` listing stale `path:line` sites (up to
  512 sites / 128 target paths), old vs. new resolution, and sorted grouped
  target paths.
- Deterministic, single-generation bounded `DecisionFollowUpCandidate` items
  (`follow_up_queue::decision_invalidation_follow_up_candidates_with_truncation`,
  capped at 16 candidates) carrying the reconciled `DecisionRef` and scoped
  repo-relative paths, optionally persisted via `--emit-follow-up-queue <path>`.
- Deterministic, blocking `EscalationProposal` inputs
  (`supervise::escalation::decision_invalidation_escalation_proposals_with_truncation`,
  capped at 16 proposals) with kind `architecture_conflict`, ingestible into
  `RunEscalationLedger` via `RunEscalationLedger::ingest_decision_invalidation`
  (and optionally persisted as ledger records via `--emit-escalations <path>`).
- Explicit `truncated`, `follow_up_candidates_truncated`, and
  `escalation_proposals_truncated` booleans whenever any bound truncates output.

Read-only recovery is provided by `DecisionStore::recompute_invalidation_for_question`
and `mars decision invalidations --repo <path> --question-key <key>`, which
recompute the full propagation report and optional follow-up/escalation
artifacts from the persisted `DecisionStore` without mutating state. During
non-simulation supervisor runs, the scheduler also snapshots existing
`DecisionStore` resolutions before waves and invokes
`RunEscalationLedger::ingest_decision_invalidation` if a decision transitions
mid-run with stale tracked citations so blocking escalation records are
captured in the run's escalation ledger.
