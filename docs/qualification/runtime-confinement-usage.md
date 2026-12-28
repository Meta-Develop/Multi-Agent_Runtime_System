# Managed runtime confinement, usage and identity (#693)

This document describes managed runtime lanes (including source-pinned lanes
where declared) and their acceptance gates.
Offline fixtures, source inspection and successful compilation cannot establish
selected-account provider acceptance or Linux containment on the executing host.
On 2026-12-26 under #693, live Linux managed writable qualification passed for
**Claude Code** at `ba441f1a` (`qual-macos-1222-r12` and
`o2-1798257566649-1599005-0`, Claude Code `2.1.352` via Lima `mars-linux`) and
for **Antigravity CLI (`antigravity` / `agy`)** in `qual-agy-693-5cc0-r1` at
`5cc00010` (`agy` `1.6.0` via Lima `mars-linux`); see
[live Linux runtime qualification evidence](live-runtime-evidence.md).
Real-provider live managed writable acceptance remains pending for the
**Cursor** lane covered here. Gemini CLI live qualification is discontinued.
Under #693, **Antigravity CLI (`antigravity` / `agy`)** supersedes Gemini CLI as
the active and qualified Google CLI lane (no live Linux managed writable run
passed for Gemini CLI before it was frozen).

## Shared admission and evidence boundaries

The static `RuntimeCapabilities::CURSOR`, `CLAUDE_CODE` and `GEMINI_CLI` rows
remain `side_effect_confinement: Unverified` and `usage_reporting: None`.
Telemetry parsers do not change these rows. The portable adapter renderer and
its `capabilities_for_launch` method do not independently admit these managed
lanes. Invocation-specific selection, account authority and containment are
checked by the existing external-agent and supervisor routes.

Managed writable launches require an explicitly selected non-delegating terminal
Worker in a disposable managed child worktree, held path claims, the existing
typed process grant and a live confinement proof matching the current command.
Selection binds executable, adapter configuration, model, effort, cwd, output
schema and assignment. The proof also binds the finalized command and authority;
changing paths, process intent or other launch inputs cannot reuse it. Neither
selection nor the worktree alone is OS containment. Parent merge/publication,
independent review and acceptance remain separate gates.

The 2026-11-02 owner decision in #829 applies after #693 comment 2. An exact
effort bound to the rendered launch is sufficient for requested-basis identity.
Check served model wherever the protocol exposes it and retain unknown served
observations as null. Gemini must render a thinking setting before an effort
request can be bound to its launch.

Cursor's common capability boundary now checks the selection snapshot even when
the caller does not supply an expected assignment ID. It also reuses
`render_managed_cursor_argv` and checks executable/config agreement. This
refuses stale selections and invalid overrides already present at selection
time, before granting the invocation-specific confinement descriptor. Source
digests, account acquisition and actual OS containment still require their
existing downstream checks.

`UsageReporting` describes a protocol available to an admitted invocation; it
is not a completeness, identity, billing, account-access or host-qualification
receipt. Static `CURSOR`, `CLAUDE_CODE` and `GEMINI_CLI` rows remain
`UsageReporting::None` and `SideEffectConfinement::Unverified`. Once per-launch
selection, account binding and managed-bridge custody are proved, their
per-launch descriptors (`CLAUDE_CODE_MANAGED`, `CURSOR_MANAGED`,
`GEMINI_MANAGED`) declare `UsageReporting::PerTurn` and
`SessionResume::Unsupported` to reflect their parent-held telemetry bridges
without granting static admission or live qualification. Missing values remain
unknown; known floors and explicitly observed zeros remain distinguishable.

## Cursor: pinned managed ACP lane

- Pin: CLI `2026.04.08-a41fba1`, with the entry and four chunk SHA256 values in
  [`managed_bridge.rs`](../../crates/mars/src/runtime_adapter/cursor/managed_bridge.rs).
  `CursorManagedInstall::bind` resolves the selected `cursor-agent` launcher,
  checks its supported package layout and binds the package's Node executable.
- Launch: the existing parent-controlled bootstrap imports only source-bound
  bytes and admits exactly `acp`. The parent selects model and effort through
  ACP session configuration; neither is a vendor argv flag in this lane.
  Operator argv, environment passthrough, cwd flag, capture and stdin changes
  are refused. The package root must match the one bound before launch.
- Authority: the production parent starts in `SharedServicesAuthority::Refuse`,
  and the bridge can only construct the network-disabled, deny-auth shared
  services used by providerless qualification. The live route needs a reviewed
  account-bound shared-services constructor with separate provider authority
  and peer/release verification. A writable completion must show an assigned
  write and a parent-owned offline check. Rejected requests latch refusal.
- Usage: the parent observes lower RPC `TurnEndedUpdate` before ACP projection.
  Input, output, cache-read and cache-write counters are optional. Complete
  counter capture requires all four for every admitted, exhausted attempt,
  without conflicts or overflow. Repeated terminal snapshots do not add spend.
  Lossless bridge integer encoding is supported; unsafe JSON numbers and
  malformed/missing buckets cannot establish completeness. Supervisor usage
  retains observed floors independently of identity.
- Identity: served model, served effort and monetary cost are unknown for this
  pin. Client-selected values and generated text are not provider identity.
  Publication uses matching launch-bound requested model/effort under the
  existing requested-basis policy, retaining null served observations. This is
  not a provider assertion or proof of complete provider billing.

Refused combinations include print-mode substitution, resume/operator launch
overrides, GUI editor launchers, unpinned package sources, replaced/moved
workspace roots, native delegation, unadmitted resource/command paths and
incomplete capture. A `cursor`/`cursor.cmd` executable that opens the editor is
not evidence of a usable `cursor-agent` runtime. Model/effort availability must
come from the selected account/session; there is no universal model allowlist
inferred from the CLI name.

See [Cursor served identity](cursor-served-identity.md) and the pinned bridge
sources. Current public website redirects do not replace this local contract.

## Claude Code: pinned fresh managed stream lane

- Pin and executable capture: offline regression fixtures pin native **2.1.137**
  (`claude-code-2.1.137/bin/.claude-wrapped`),
  SHA256 `404ef447ddea09867ba29f6c5aecccafd3951b6fd6021f118a49295bbae90238`
  (an unverified or Windows executable does not satisfy Linux managed
  confinement). On Linux, writable Claude Worker launches bind the canonical
  non-symlink Claude Code executable path and SHA-256 in
  `WritableRuntimeSelectionEvidence` (while read-only launches use the verified
  executable identity directly), re-verify byte identity before release, and
  capture the binary into a sealed `PinnedDirectExecutable` (up to `512 MiB`)
  for `ExternalClaude` execution.
- Selection: validated Claude model ID (such as `claude-sonnet-4-6` in offline
  fixtures or catalog-resolved `claude-haiku-5-5` / `claude-sonnet-5-6` in live
  selection) with explicit effort `low`, `medium`, `high`, `xhigh` or `max`,
  absolute cwd, stdout capture and prompt on stdin. The immutable fresh argv
  includes `-p --output-format stream-json --verbose --include-partial-messages
  --setting-sources= --strict-mcp-config --disable-slash-commands`. Writable
  managed Workers admit only `Read,Glob,Grep,Edit,Write,Bash`
  (`CLAUDE_NATIVE_TOOLS`, with `bind_worker_journal_append_operation` wired
  inside strict `ExternalClaude` systemd confinement), whereas read-only roles
  (`read_only_argument_template`) admit only `Read,Glob,Grep`
  (`CLAUDE_READ_ONLY_TOOLS`). Claude Code `2.1.352`'s synthetic non-callable
  `DeferredToolPlaceholder` declaration is admitted in broker/witness
  declaration checks while remaining forbidden as an executable `tool_use` call,
  and authenticated model/tool-qualified `POST /v1/messages/count_tokens`
  requests are answered locally with HTTP `404` without upstream forwarding.
- Authentication: bare API-key and managed OAuth are distinct contracts.
  The selected-account managed OAuth route removes `--bare` at its pinned
  transition, uses private settings/credentials, and relays the child's private
  loopback connection through a parent-owned Unix socket in an owner-private
  `0700` relay directory. Parent binding covers account, reservation, launch
  digest, nonce, deadline and registered helper PID/start identity/cgroup. A
  bare key does not substitute for that OAuth lane.
- Usage: raw message starts/deltas/stops, assistant fragments, `2.1.352`
  `system:status` / `system:thinking_tokens` frames, parallel `tool_use` turn
  counts and final result are reconciled by the collector, then checked against
  a parent-held whole-call broker witness. Cumulative snapshots are not summed
  as separate calls. Input/cache creation/cache read/output buckets remain
  separate until checked aggregation. Missing counters, malformed order,
  duplicate/conflicting fields, truncation, interrupted traffic or a missing
  witness cannot become complete usage. Known floors can survive a refused
  result.
- Identity: API response `message.model` is reconciled with assistant/result
  model evidence and captured broker responses. It must match the requested
  primary model. Init/configuration model and request effort are not served
  observations. Served effort remains unknown; existing publication policy
  records the exact bound requested effort and refuses a reported contradiction.
- Live Linux managed writable qualification (2026-12-26, commit `ba441f1a`):
  passed end-to-end on clean `mars 0.4.0`
  (`source_revision=ba441f1a56aa022f1a34ef97f31006fa2eaa555c`,
  `source_state=clean`, matched macOS arm64 host and Linux guest
  `/usr/local/bin/mars` binaries) via Lima `mars-linux` (Ubuntu 26.04.1 LTS,
  `aarch64`) with Claude Code `2.1.352`
  (`/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe`).
  Goal-driven Depth-1 run `qual-macos-1222-r12` (`1m49s`, exit `0`) and
  bare-instruction run `o2-1798257566649-1599005-0` (`1m52s`, exit `0`) both
  finalized with `status: "succeeded"`, `accepted: true`, `publishable: true`,
  `usage_complete: true`, `environment_failures: []`, `process_observed` usage
  (`396,292` and `278,399` aggregate tokens across Worker `claude-haiku-5-5` /
  `low` and 3/3 accepting read-only auditors `claude-sonnet-5-6` / `high`),
  clean host patch/test/merge integration on Run 1, and zero residual `mars-*`
  systemd units. See
  [live Linux runtime qualification evidence](live-runtime-evidence.md#live-end-to-end-qualification-pass-2026-12-26-commit-ba441f1a).

Resume, fallback model switches, primary/auxiliary model confusion, delegated
subagent attribution, MCP/delegation tools, shell/native command execution on
read-only roles (or outside confined writable `ExternalClaude` Worker custody),
operator argv/environment drift, widened workspace authority and missing
whole-call custody are refused for this lane. The broker's narrowly classified
auxiliary traffic is included in whole-call accounting; it cannot impersonate
the primary response model. A collector can retain complete usage even when
identity/publication refuses; accounting and publication are separate decisions.

See [Claude served identity](claude-served-identity.md). The
[official headless documentation](https://code.claude.com/docs/en/headless)
documents print mode and stream-json with partial messages; it does not qualify
this pinned executable, OAuth transition or broker witness. CLI cost fields do
not establish the actual provider bill.

## Antigravity CLI: active Google CLI managed stream lane

In [`capabilities.rs`](../../crates/mars/src/runtime_adapter/capabilities.rs),
`RuntimeCapabilities::ANTIGRAVITY` keeps static managed-worktree admission
closed (`side_effect_confinement: Unverified`) and primary-worktree admission
refused. The per-launch `RuntimeCapabilities::ANTIGRAVITY_MANAGED` descriptor
(`side_effect_confinement: Verified`, `session_resume: Unsupported`) applies
only after verification of the exact immutable writable launch contract and
outer Linux systemd confinement.

- Launch and stream custody: this lane has no static CLI version or binary
  digest pin in source; the launch contract fixes the argument template, stdin
  JSON prompt event, `stream-json` stdout capture, absolute cwd and empty
  environment passthrough, permitting only the executable path
  (`MARS_ANTIGRAVITY_BIN` / `--runtime-bin`) to differ. Writable Workers use
  `--mode accept-edits --sandbox --dangerously-skip-permissions --input-format
  stream-json --output-format stream-json --no-server --model {model}` under
  `AntigravityStreamMode::WritableWorktree`; read-only roles use `--mode plan`
  under `AntigravityStreamMode::ReadOnly` (strict 5-tool read-only allowlist
  with post-turn delegation/tool audit). Stream parsing enforces `init` ->
  `step_update` -> unique `result` ordering, tracks conversation-id and model
  contradictions, normalizes mutation paths, and checks optional terminal usage
  (`input_tokens + output_tokens == total_tokens` when reported); downstream
  checks enforce model agreement and workspace containment.
- Confinement and journal binding (`5cc00010`, tip `c9931ac9`):
  `bind_worker_journal_append_operation` binds admitted writable Antigravity
  Workers to the read-only running `mars` journal helper and the exact
  device/inode-bound `journal-append` prefix. The opt-in private `devpts`
  launcher enables `agy`'s PTY-backed `run_command` under `PrivateDevices=yes`
  and `PrivateUsers=yes` while preserving outer systemd confinement: it uses
  `--user --mount --map-current-user --keep-caps`, mounts a `newinstance`
  `devpts` and `/dev/ptmx`, drops all five capability sets via `setpriv` to
  `0000000000000000`, and enforces a non-root UID, `NoNewPrivs=1`, and
  `Seccomp=2`.
- Live Linux managed writable qualification (2026-12-26, run
  `qual-agy-693-5cc0-r1` at `5cc00010`): passed from macOS arm64 through Lima
  `mars-linux` (Ubuntu 26.04.1 LTS, `aarch64`) on clean `mars 0.4.0`
  (`source_revision=5cc000104b6c9881e5d0bd09be3c1d4110979372`,
  `source_state=clean`, binary SHA-256
  `66df43ec64ba2f3551fd335a2b482cb741764975a82c48e9043c75d9988a84b0`) with
  guest `/usr/local/bin/agy` `1.6.0` (SHA-256
  `12ee72800aa6af34334db51f37603a50f4b04c009bb62b1933115978938695ae`). Selected
  Worker `gemini-4-carbon-medium` (`medium`) and Supervisor, GateClassifier, and
  Auditor `gemini-4-neon-high` (`xhigh`) exited `0` in `4m23s` with
  `status: succeeded`, `accepted: true`, `publishable: true`, `rejected: false`,
  `usage_complete: true`, `files_changed: ["calc.py"]`, `gate_denials: []`, and
  `environment_failures: []`. Observed usage totaled `197,780` tokens (`178,574`
  input and `19,206` output: Worker `121,466`; 3/3 accepting independent
  read-only Antigravity auditors `76,314` across `parent-acceptance` `42,773`,
  `output-only` `18,221`, and `diff-only` `15,320`), with a clean candidate diff
  limited to `calc.py` and zero residual `mars-*` systemd units. See
  [live Linux runtime qualification evidence](live-runtime-evidence.md#antigravity-cli-managed-writable-qualification-693).

## Gemini CLI: legacy pinned private bootstrap and wire lane

`gemini-cli` is frozen in legacy maintenance. The source-pinned lane and
offline regressions are preserved with fail-closed admission. No further live
qualification is planned.

- Pin: CLI **0.41.2** and Node **22.22.2**, configured via operator-supplied
  environment pins (`MARS_GEMINI_PINNED_NODE`, optional
  `MARS_GEMINI_PINNED_NODE_RESOLVED`, `MARS_GEMINI_PINNED_NODE_SHA256`,
  `MARS_GEMINI_PINNED_BIN`, `MARS_GEMINI_PINNED_VENDOR_ROOT`) validated by
  `GeminiBootstrapDescriptor` and the imported closure/digests in
  [`gemini_managed_bootstrap.mjs`](../../crates/mars/src/runtime_adapter/gemini_managed_bootstrap.mjs).
  Both the resolved Node executable and `MARS_GEMINI_PINNED_VENDOR_ROOT` must be
  canonical immutable paths under `/nix/store` (the read-only store mounted into
  the confined bridge profile); the bridge verifies and launches the resolved
  `/nix/store` Node executable directly. Ambient PATH, a different CLI version,
  arbitrary operator arguments and a replaced closure are refused. Node launches
  the managed bootstrap directly; it does not execute a generic telemetry command
  as the managed route.
- Authority: selected personal OAuth account, finite live token reservation,
  authenticated private socket, PID/start/cgroup identity, nonce, ordered ACKs,
  source closure and native-tool journal. Read-only roles admit the existing
  non-delegating researcher/auditor/gate-classifier/consultant process intents;
  writable authority is limited to the admitted terminal Worker. Native read
  tools are constrained; managed writes additionally admit native Write/Edit.
  Shell, delegation, MCP, extensions, hooks and arbitrary external I/O refuse.
- Usage: the private wire observer captures response `usageMetadata` before CLI
  telemetry. Every generation attempt must finish at clean EOF with a final
  snapshot explicitly containing prompt, candidates, total, cached, thoughts
  and tool-use-prompt counters. Partial snapshots cannot be combined into a
  fabricated complete final snapshot. Distinct attempts use checked sums;
  cached input is already included in prompt. Startup/auth requests must also
  terminate and cannot inject generation counters. Evidence binds the complete
  parent-held command, including role/attempt/process grant/paths/delegation
  posture, and cannot be restored from worker logs or serialized reports.
- Identity: raw response `modelVersion` is observed without request-model
  fallback. Model observations can survive missing counters, but do not make
  usage complete. Completion requires the exact selected model to match the
  response model. No fixed model list is inferred from version; catalog and
  account admission remain required. Served effort is unknown. Explicit effort
  selection is unsupported because this model-only bootstrap does not render
  a thinking configuration. Preflight refuses explicit effort and missing or
  malformed model IDs before acquiring account launch authority. The supervisor
  uses the selected effort for routing and binds the Gemini Worker command to
  the selected model alone. Mismatched, multiple or fallback models fail
  completion identity checks.

The [official headless reference](https://geminicli.com/docs/cli/headless/)
distinguishes terminal `json` (one response/stats document) from `stream-json`
(newline-delimited init/message/tool/error/result events). The separate native
observers parse these bounded shapes, including the installed Windows 0.27.3
stream variant without per-model stats. Their model labels are configuration or
ambiguous telemetry keys, not verified served identity. Upstream missing-counter
defaults prevent these telemetry documents from proving provider billing.
Neither observer grants MARS usage custody, pricing or confinement. The private
managed bootstrap/wire route is the accounting path.

See [bootstrap contract](../../crates/mars/src/runtime_adapter/gemini_managed_bootstrap.md)
and [wire contract](../../crates/mars/src/runtime_adapter/gemini_code_assist_wire.md).
Reliable supervised settlement requires successful safe identity-matching
completion with complete private usage; other released runs retain estimates
or missing usage. Refund without release still requires verified quiescence.
USD cost, provider pricing and subscription conversion remain unknown.

## Linux containment and pending acceptance

Required containment uses the existing Linux user-systemd/cgroup-v2 backend,
pre-execution start gates, namespace/mount verification, private runtime homes,
sanitized environment, protected control paths, bounded resources and verified
empty process-tree cleanup. Side-effect evidence and process-tree evidence are
independent and both must pass. Claude uses `ExternalClaude`, Cursor uses `ExternalCursor`, Antigravity CLI uses
verified Linux systemd network/worktree confinement with the capability-dropped
private `devpts` PTY launcher for writable Workers, and legacy Gemini online
uses `GeminiOnlineBridge` with its isolated host view and controlled resolver.
Providerless offline profiles exercise their own exact scopes and do not qualify
an online provider lane.

Windows Job Objects, Unix process groups, `TrustedBestEffort`, a successful exit
or an SSH transport receipt cannot substitute for verified side-effect
containment. Windows/macOS execution does not qualify these Linux managed lanes.

Offline regressions cover parser failures, observed-zero versus absent usage,
identity contradictions, delegation, stale evidence and widened paths. The
common regressions in `crates/mars/src/runtime_adapter/managed_confinement_tests.rs` run as
`external_agent::managed_confinement_tests`; they exercise actual common
selection methods without spawning vendor programs. Runtime-specific suites
exercise the existing private receivers and supervisor consumers. Synthetic
fixtures are not provider receipts.

Run coordinated compilation and the applicable offline suites, including the
Linux-only receiver and containment cases, before live qualification. Windows
checks cover the portable source and fixtures. Linux checks cover the actual
containment backend and its private receivers.

Under #693, live Linux managed writable qualification passed on 2026-12-26 for
**Claude Code** at `ba441f1a` (`qual-macos-1222-r12` and
`o2-1798257566649-1599005-0`, Claude Code `2.1.352`) and for **Antigravity CLI**
in `qual-agy-693-5cc0-r1` at `5cc00010` (`agy` `1.6.0`), with confined
managed-worktree writes, bound Worker `journal-append` records, complete
observed usage, broker-witnessed served-model verification for Claude Code
and requested-model identity verification (retaining unknown served model and
effort) for Antigravity CLI, 3/3 independent read-only auditor acceptance,
and zero residual `mars-*` systemd units (see
[live Linux runtime qualification evidence](live-runtime-evidence.md)).
Production acceptance for remaining unaccepted lanes (including **Cursor** under
#693) and re-qualification after host, pin, or contract changes still need an
actual admitted selected-account run on the exact Linux host and any declared
pins, substantive confined work, authentic usage and identity observations with
unknowns retained, command/result journal, negative path/delegation/identity
cases, verified cancellation/cleanup, independent non-authoring review and
parent acceptance. Gemini CLI is frozen and its fail-closed lane is retained for
legacy maintenance and offline regression coverage.
