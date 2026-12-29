# MARS integration: account authority with automatic multi-account selection

Status: proposed version 1 contract tracked in [MARS issue #409](https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/409).
The original design discussion is [CAM issue #16](https://github.com/Meta-Develop/Coding-Agent-Manager/issues/16).
This document specifies work to implement and review. It does not advertise a
working headless service, Codex launch adapter, or reset scheduler.

**Repository packaging.** MARS and the headless `coding-agent-manager` core crate
(`crates/account-manager`, rlib plus the `account-authority` binary) share the root workspace and `Cargo.lock`, so
`cargo package --locked --workspace --no-default-features` verifies MARS plus core
without registry publish. The Tauri shell (`coding-agent-manager-desktop` at
`apps/desktop/src-tauri`) is a separate workspace with its own
`src-tauri/Cargo.lock`, consuming the same `crates/account-manager` sources via a path
dependency. Root `cargo audit --deny warnings` and `cargo deny` apply to the root
lock only; desktop-only advisories stay on the documented desktop baseline
([DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md)), not root suppressions.

MARS Desktop owns accounts, login, and credential use.
[Multi-Agent Runtime System (MARS)](https://github.com/Meta-Develop/Multi-Agent_Runtime_System)
owns task execution, resource admission, proposal validation, and review. The
integration lets MARS request an operation using one exact account
incarnation. By default (`Auto`, owner policy) the manager selects and switches
across **all complete registered accounts of a provider** from live usage and
reset timing (see [section 4.1](#41-multi-account-automatic-selection)); a
provider may instead be manually pinned to one account (`Pinned`). Once an
operation is admitted, its account binding is frozen: a later automatic or
manual switch never changes a running operation's identity, and a failed
operation is never silently replayed on another account.

## 1. Current implementation

These are repository implementation facts, not evidence that a vendor accepts a
credential or grants access to a model. Provider behavior remains subject to the
confidence markers in [the research notes](research/README.md).

| Existing seam                                              | Available today                                                                                                                                                                                                                                                                                                                                           | Required addition                                                                                                                                                  |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ProviderAdapter` in `src-tauri/src/providers/mod.rs`      | Provider detection, account listing, capability declarations, and provider-specific lifecycle hooks.                                                                                                                                                                                                                                                      | Account-scoped observations and fixed operation capabilities.                                                                                                      |
| `StoredAccountRegistry` in the same module                 | Atomic versioned pending/complete/deleting metadata; at most one selected complete account per provider.                                                                                                                                                                                                                                                  | Cross-process coordination, selection revisions, and account incarnation identity. The current mutex protects only one process.                                    |
| `launch_spec_for`, `select_launch_account`, `spawn_launch` | Adapter/account validation and core-owned child environment for Gemini and Grok. Credentials remain inside native code.                                                                                                                                                                                                                                   | An immutable operation binding and structured lifecycle/result channel. Existing launch inherits stdio and returns a PID.                                          |
| `providers/codex_cli.rs`                                   | Isolated vendor login, stored-account listing, and a backed-up live `auth.json` switch.                                                                                                                                                                                                                                                                   | Managed account selection and isolated operation launch. Codex does not advertise `launch-tool`. Byte equality with live credentials is not remote authentication. |
| `providers/gemini_oauth.rs` and `providers/gemini_cli.rs`  | Native Google loopback OAuth and managed Gemini launch selection.                                                                                                                                                                                                                                                                                         | Integration lifecycle projections and verified subscription/model evidence. OAuth alone does not establish Google AI Pro entitlement.                              |
| `commands.rs` and the Accounts UI                          | Manual account actions and asynchronous waiting for blocking login.                                                                                                                                                                                                                                                                                       | Shared authority service calls and recoverable login progress. No common login status/cancel operation exists.                                                     |
| `model.rs`, `ProviderAdapter::quota`, and Dashboard        | Sourced snapshots and distinct available/no-signal/failed outcomes. Live provider quota probes return numeric observations for Claude Code, Codex, Antigravity, Vibe, Copilot and Gemini CLI. Verified snapshots and 429 cooldowns persist secret-free in `usage-ledger.json`, and local consumption, holds and settled receipts in `account-usage.json`. | Model discovery and reset scheduling are absent.                                                                                                                   |
| `main.rs`, `lib.rs`, and `Cargo.toml`                      | Core logic lives in `crates/account-manager` (`--no-default-features`); the desktop shell adds Tauri commands and the `coding-agent-manager` binary; core ships the `account-authority` listen binary.                                                                                                                                                    | A shared service entry point beyond the socket listen loop; MARS-side wiring remains separate.                                                                     |

The relay is a separate interface. Its runtime targets do not consume managed
account selection, and its ordered rules can advance after HTTP 429. The MARS
account route must not enter that fallback path. Existing relay behavior is not
changed by this proposal.

## 2. Deployment and authority

The first deployment places the manager authority and MARS in the same Linux/WSL
environment. The authority owns the managed account homes and credential store.
It runs independently of a webview. Desktop commands and headless commands use
the same native account service below the Tauri boundary; they must not maintain
competing account registries.

The initial transport is a local Unix socket with configured server identity and
an explicit caller policy. Both sides verify the peer using operating-system
credentials. Endpoint traversal must reject unsafe links, ownership, or writable
ancestry; filesystem permission and peer checks are required before dispatch.
The service must not become reachable through the unauthenticated relay.

A later Windows interface connects to this same authority through a separately
reviewed authenticated transport. It must not copy credentials to Windows or
silently select a Windows account instead. That transport is not part of version
1 implementation readiness. Unsupported platforms report that limitation.

Authentication is not proof of a user gesture. Selection and login mutations
belong to the explicit operator control path, not model-supplied plans, prompts,
or metadata. A MARS execution caller receives only the operation permissions
needed to observe and use its frozen selection.

The security rules in [SECURITY_MODEL.md](SECURITY_MODEL.md) continue to apply.
Only native adapter code resolves a credential or derives a managed home. IPC
must not accept arbitrary executables, arguments, working directories,
environment maps, credential locations, or upstream endpoints. Fixed operation
profiles belong to protected operator configuration and compiled adapters.

## 3. Version and request boundary

The proposed protocol uses UTF-8 JSON with a versioned envelope. Field names use
the existing camelCase convention. An operation tag selects a closed request
type; there is no generic command or argument passthrough.

```json
{
  "protocolVersion": 1,
  "requestId": "example-request",
  "operation": "selection.get",
  "providerId": "codex-cli"
}
```

A response echoes `protocolVersion` and `requestId` and contains exactly one of
`result` or `error`. Errors have a closed `code`, not raw subprocess output,
upstream error text, or filesystem paths. The version 1 codes are
`invalid-request`, `unsupported-version`, `access-denied`, `unsupported-operation`,
`unknown-account`, `stale-selection`, `stale-account`, `busy`,
`reauthentication-required`, `unavailable`, `state-unavailable`, and
`outcome-unknown`. A failed observation is data in its operation result when the
request itself was accepted; it must not masquerade as an empty successful list.

Unknown fields, duplicate fields, unknown operation/enum values, malformed
identifiers, and invalid numeric values are refusals. Missing optional evidence
has an explicit representation; absence must not acquire a numeric default.

The framing format, byte bounds, request deadlines, and identifier encodings
must be pinned in the implementation's wire schema before a client is enabled.
They are not inherited from the relay or from vendor model capacities. The
authority must enforce finite operator-configured admission and response bounds,
and the client must enforce compatible bounds independently. Oversized input or
output is refused, never truncated into a valid-looking request or proposal.

`authority.describe` returns the protocol version, opaque authority identity,
implemented operations, and applicable local transport bounds. Advertising an
operation is a promise that its implementation exists, not that every provider
supports it. Caller authentication precedes even this response.

## 4. Selection and account identity

A selection binding has the following fields:

| Field                                | Meaning                                                                                                                                                               |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `authorityId`                        | Opaque identity of this manager state. A different authority is not interchangeable.                                                                                  |
| `providerId`                         | Exact registered adapter, such as `codex-cli`.                                                                                                                        |
| `accountId` and `accountIncarnation` | Manager-assigned account identifier plus an opaque incarnation distinguishing replacement or re-created material. Neither is a vendor principal or credential digest. |
| `selectionRevision`                  | Opaque equality token changed by a selection mutation or invalidation. Clients do not parse it as a number.                                                           |

Selection remains per provider, matching the existing registry. MARS operator
configuration must name the provider and hold the returned exact binding; it
must not iterate other providers' selections when the requested route fails.
An account label, masked identity, list position, runtime name, or model name is
never an execution binding.

An ordinary verified refresh of the same account may preserve its incarnation.
An explicit replacement login or delete/re-create must invalidate it. If the
adapter cannot establish that an external change preserves identity, it must
refuse the old binding rather than assume continuity. Account identity is for
attribution; it proves no shared billing or quota boundary between accounts.

| Operation         | Closed input and effect                                                                                                                                                                                                                                                                                                                                               |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `accounts.list`   | `providerId`; returns non-secret manager records and separately identified local observations. No login, remote model/quota probe, or automatic selection.                                                                                                                                                                                                            |
| `selection.get`   | `providerId`; returns the selection binding or an explicit unselected result.                                                                                                                                                                                                                                                                                         |
| `selection.set`   | Exact `providerId`, `accountId`, `accountIncarnation`, and expected revision from `selection.get`; changes selection only after validation. An unselected result also carries a revision for compare-and-set.                                                                                                                                                         |
| `account.observe` | Either the exact selection `binding` (original form) or `providerId` + `accountId` + `accountIncarnation` naming any complete account, selected or not (mutually exclusive), and an explicit set drawn from `auth`, `models`, and `quota`; queries only that account under its own use lease and never changes the selection. Unsupported categories remain explicit. |

Selection validation and its atomic update require a shared cross-process lock.
The authority must re-read and compare state under that lock, without losing
concurrent settings. Incomplete/deleting accounts cannot be selected or launched.
Malformed state must be preserved and refused, not replaced with an empty
registry. An explicit initialization/recovery path is required when durable
state is absent or invalid.

Account use also requires a shared lease on the exact incarnation. Observation
and operation use hold that lease while accessing managed material. Replacement
login, deletion, or other incarnation-changing writes must wait or refuse while
it is in use; they cannot change a running child's identity underneath its
binding. Verified same-account refresh may continue under the adapter's documented
coordination. Changing the future selection is permitted and does not require
replacing active material. After caller death, unresolved child use remains a
barrier to replacement until recovery establishes that use has ended. A registry
lock cannot prevent arbitrary external credential edits; detected conflicting
changes invalidate the old binding and leave uncertain outcomes explicit.

Observation results identify the binding, observation time, provenance, and
freshness separately from their content. Each category distinguishes unknown,
observed, unavailable, and failed states. Model records name exact IDs and
supported/default efforts when known; listing a model does not prove entitlement.
Quota records retain the actual provider window identity, utilization, reset
time, and duration when available. Unknown values are not zero or unlimited.
Neither observation nor a passed local reset timestamp authorizes inference.

### 4.1 Multi-account automatic selection

Owner policy: **by default every provider is `Auto`.** All `Complete`
accounts of the provider (`StoredAccountRegistry::list_complete_accounts`,
selected or not) are candidates, and the manager selects and switches among them
from live usage and reset timing. A provider may be manually pinned with
`Pinned`, which uses only the named account.

The non-secret policy lives in `selection-policy.json` (schema version 1,
`deny_unknown_fields`, atomic write; `paths::selection_policy_path`). It holds
only `providerId`, `mode` (`auto` | `pinned`), and `pinnedAccountId`. A missing
file means every provider is `Auto`. `SelectionPolicyStore` provides
`load`, `policy_for` (defaulting to `Auto`), `set_auto`, and `set_pinned`.
The registry's per-provider selected account (`selection.get`/`selection.set`)
keeps its meaning as the manual pin and compare-and-set target for launches; the
relay router and managed-target resolution use the policy.

`account_selection::rank_accounts` is pure (no I/O) and returns every candidate,
best first:

1. **Not eligible, reported with a reason.** `AccountEligibility::Throttled`
   (an observed 429 deadline is still in the future) and
   `AccountEligibility::Exhausted` (verified utilization of 100% or more with no
   overage) are never selected but stay in the result so the UI/CLI can say why.
2. **Healthy known accounts** rank by remaining quota (`1 - utilization`) plus
   an **expiring-quota burn-down boost**: when the remaining fraction exceeds the
   fraction of the window left until reset, the surplus is about to be lost, so
   the boost grows with that surplus and with how imminent the reset is. The window
   length comes from the provider label (`5h`, `7d`, `1m`, `30d`, ...), defaulting
   to one hour for unrecognized labels.
3. **Unknown quota** (no verified observation) ranks behind healthy known
   accounts. No number is ever invented for it.
4. **Near exhaustion** (utilization of 90% or more) ranks last and is used only
   when nothing healthier is eligible.

Ties break deterministically: sooner `resetsAt`, lower utilization, the
currently selected account, then `accountId`.

**Per-account observation.** `observe_account_with_deadline` (and the
`account.observe` per-account form) observes Models, Quota, and Auth for any
complete account under a shared per-account use lease
(`StoredAccountRegistry::acquire_account_use`). It verifies the account exists,
is `Complete`, and matches the expected incarnation, and never changes the
selection or its revision. Leases on different accounts of one provider are
independent and may be held concurrently.

**Durable usage ledger.** Verified quota snapshots and 429 throttle deadlines
are persisted secret-free in `usage-ledger.json` (schema version 1, atomic write,
`paths::usage_ledger_path`), keyed by provider, account, account incarnation,
model, and window label, with provenance (`QuotaSource`), `capturedAt`, and
`resetsAt`. The ledger is bounded (512 entries), prunes expired entries
(`resetsAt` passed, or more than 15 minutes old without a reset) and stale
incarnations, and stores no credentials, tokens, or fingerprints.
`ObservedQuotaCache::with_persistence(path)` loads it at startup and writes
through on every change. The routed relay records its response-header observations
(`relay_header` provenance) into that very durable cache (`relay_quota_cache`, one
shared instance per ledger path, the one the dashboard reads), so an observation
for a registered, incarnation-bound target is on disk the moment it is received and
a restart before the dashboard polls never loses it; `ObservedQuotaCache::new()` stays disposable and
in-memory. Restored entries are dropped by the first credential-fingerprint
reconciliation of their incarnation exactly like any other unproven observation,
and a replaced account (new incarnation) never inherits another's usage.
An account invalidation (removal, credential change) is persisted in the same
locked write as an `invalidations` watermark per incarnation (`invalidatedAt`),
so a snapshot captured, or a 429 dispatched, at or before it is never loaded or
re-imported by any process, including a relay that learns of the invalidation
only when it next writes. Dropping snapshots that carry malformed rate-limit
headers does not move that watermark: the 429 that carried them still records
and persists its own cooldown.

**Durable local consumption and reservations.** What MARS itself observed
consuming an account (supervised runs, admission reconciliation) and what is
currently held against it is persisted secret-free in `account-usage.json`
(schema `schemas/account-usage-v1.schema.json`, atomic write under the registry
file lock, `paths::account_usage_path`). Records are keyed by provider, account,
account incarnation, window label, reset boundary and unit
(`tokens`, `allowance_units`, `basis_points`, `usd`, `unknown`) and carry a
provenance: `local_observed` (measured), `local_estimated` (any conservative or
reservation-based charge in the row) or `unknown`. `provider_probe` and
`relay_header` observations are quota snapshots persisted in `usage-ledger.json`,
never in `account-usage.json`. `stale` is derived at read time once the reset boundary has passed
(or, without a boundary, after 24 hours) and is never persisted. Local consumption rows with `ResetWindow::None` (`unbounded`) never go stale and never expire after 24 hours; other reset-less records still go stale after 24 hours. An `unknown`
row carries no number, no request count and no attribution; the published schema
rejects one that does.

_Attribution._ Several workspaces can draw on one account window. Each row stores
a bounded per-source attribution list (`att-<hash of the attribution label>`, derived from the
repository path, with a distinct `-est` label for estimated shares; measured
and estimated shares are separate sources). A workspace's replay replaces only
its own contribution (idempotent), the row's consumption is the sum, and the
provenance is `local_estimated` as soon as an estimated share is non-zero, so an
estimate is never presented as a measured actual. Rolling windows take their
reset boundary per event (`event time + window length`, see _Rolling windows
expire event by event_ below), so workspaces legitimately produce different rows
for the same window: admission and totals sum the distinct sources across all
active rows (a source seen under two boundaries contributes the sum of its
per-event slices, one slice per boundary, because each event is charged to
exactly one window) instead of taking the largest row. Settlement mirrors the
journal immediately (not lazily on a later budget read): the hold is dropped and
the charge recorded in one locked ledger transaction, so a concurrent dispatch
never sees neither. A settlement that arrives after its hold expired still
records the actual, and a settlement that crosses a window reset is charged to
the window active at settlement time. A row keeps at most 64 sources; past that,
the oldest settlements are folded into one `settled-rollover` source, so the exact
total survives and no nonzero settlement is dropped.

_Holds and units._ The optimizer reads token holds in the pool's own window; the
shared-account coordinator holds `allowance_units` in the weekly window. They are
different units and are never mixed. A hold is checked together with current
consumption and every concurrent hold against the operator ceiling under one file
lock, all or nothing. The coordinator route of a trust file may name a
`registered_account`; its reservations and settlements are then recorded against
that exact account incarnation, frozen when the route is bound, with the operator's
known weekly reset boundary and the route's declared `weekly_capacity_units` (the
window's capacity in allowance units, which a fractional hard ceiling needs). A hold or settlement that cannot be recorded for an
account with operator limits (or whose frozen binding no longer holds) refuses the
dispatch or surfaces the error instead of being dropped. Journal entries carry the
account incarnation frozen at launch, and replay into the durable ledger counts
only entries recorded under exactly that incarnation, so a replaced account never
inherits its predecessor's journal; the optimizer's workspace projection applies the
same incarnation filter. Every dispatch, whatever its runtime (not only live-granted
Codex Supervisor Workers), holds its proposed spend against its pool's durable
ceiling at admission, before launch, and the pool is frozen for settlement. A
coordinator reservation is checked against the account's hard ceiling applied to
the window's known capacity in allowance units; a ceiling over a window whose
capacity is unknown (no `weekly_capacity_units` on the route) fails closed instead
of being skipped. A runtime with several
pools (two accounts) has no implicit launch account: the launch must run under
exactly the account a pool is bound to (a different account, a replaced
incarnation or a local login fails closed before launch), and reconciliation
refuses an unbound dispatch as ambiguous instead of charging whichever pool is
listed first.

_Integrity and redaction._ Both documents carry an HMAC-SHA256 tag
(`hmac-sha256-v1:...`) keyed by a random 32-byte owner-only key stored beside them
(`account-state-integrity-v1.key`). A load that finds a missing tag or key, or a
mismatch, fails closed (selection refuses instead of trusting edited limits or
usage). The threat model is edits by anything that cannot read the key, not a
process running as the same user. Identifiers follow strict allowlist grammars
(provider `[a-z][a-z0-9-]{0,31}`, account `[A-Za-z0-9_-]{1,128}`, incarnation 32
lowercase hex, window labels `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}` (at most 64
characters), reservation ids `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`) and
credential-shaped values (token prefixes, JWT-like, long mixed alphanumerics)
are refused on both the usage and limits writers; the published schemas carry the
same rejection (`$defs/credentialShaped`). A grammar cannot prove that a
value is an opaque id, so both writers additionally persist an account only when
`(provider, account, incarnation)` is a complete account of the stored-account
registry; any other string is refused. The usage document is only ever written
through the registered-account recorder (there is no raw save of an arbitrary
ledger), and a caller-supplied attribution label (a workspace, a settlement) is
never persisted verbatim: it is stored as an irreversible `att-<sha256 prefix>`
or `settle-<sha256 prefix>` id. History is kept 30 days and is bounded.

_Rolling windows expire event by event._ A workspace's consumption of a rolling
window is recorded as one slice per distinct journal event time (at most 16;
closer events merge toward the later time, so consumption is only ever counted
slightly longer, never dropped early), each under its own `event time + window
length` reset boundary. With events at 10:00 and 12:00 in a 5-hour window, only
the 10:00 event leaves the account window at 15:00; the 12:00 event keeps counting
until 17:00. A workspace replay replaces all of its slices of the window at once,
the durable batch that settles a hold is staged and committed atomically (a
rejected charge never releases the hold; a failed journal projection never drops
it either), and the ids of settlements compacted into the rollover bucket are
remembered for as long as the row is retained (fail-closed ceiling of 16,384 per
row) so a replayed receipt is never charged twice. Pruning past 1,024 rows evicts
only rows whose window has elapsed: the rows of active windows are always kept, so
admission never understates active consumption.

_Settled receipts outlive their rows._ Separately from the per-row memory, the
document keeps a document-wide `settledReceipts` set of every settlement id
already charged (one record per account window label). A receipt is retained
after the consumption row it was charged to is pruned or compacted, so replaying
it later can never recharge it into a newer window; receipts leave the set only
with their account (removal or re-enrolment), never by age. The set is capped at
16,384 entries and fails closed: at the cap a settlement with a new receipt id is
refused (the settlement stays pending and the hold expires or replays) instead of
forgetting an older receipt to make room, while a replay of an already-settled id
is still recognised and charges nothing. Settlement also fails closed on the
account registry: a registry that cannot be read (I/O, corruption or lock error)
is returned as a settlement error, not as zero contributions; only a cleanly read
registry that no longer holds the frozen account incarnation settles as zero.

**Per-account limits and warnings.** `account-limits.json`
(`schemas/account-limits-v1.schema.json`, `mars account limits`, the
`set_account_limits` command) stores an optional soft threshold, hard threshold
and reserve floor per account **incarnation**, as fractions of a provider window.
The effective hard ceiling is `min(hard, 1 - reserveFloor)`. At or above the soft
threshold an account is deprioritized; at or above the ceiling it is
`limit-reached` and never auto-selected, and paid overage does not override a
reserve floor. A configured hard ceiling or reserve floor with no verified,
unexpired utilization is `limit-unverifiable` and also blocks selection (fail
closed); a soft-only configuration merely warns. Every warning (`soft`, `hard`,
`reserve_floor`, `exhausted`, `throttled`, `unverifiable`) names the provider,
account, window and, when known, the reset time. A pinned account is never
silently replaced; it is warned about instead.

_Schema versus validator._ The published JSON Schema validates each field's own
bounds (`[0.0, 1.0]`, thresholds above `0.0`, reserve floor below `1.0`). JSON
Schema Draft 2020-12 cannot compare two values of one instance, so the
cross-field invariants, `soft <= hard` and `soft <= 1 - reserveFloor` (the
effective ceiling is `min(hard, 1 - reserveFloor)`), are enforced only by the
Rust load and write validation (`AccountLimits::validate` in
`crates/account-manager/src/account_limits.rs`). A document with `soft` 80% and
`hard` 50% therefore passes the schema but is refused by the writer and the
loader; Rust stays the authority.

`mars account limits` changes only the fields named: `--soft` alone keeps the
stored hard threshold and reserve floor; `--clear-soft`, `--clear-hard`,
`--clear-reserve-floor` remove one field and `--clear` removes all. The merged
result is validated under the file lock. `set_account_limits` in the desktop app
also refreshes a running routed relay in place, and a running relay re-reads the
persisted limits file whenever it changes (checked before each routing decision),
so a change made by `mars account limits` in another process applies to the next
request too, without a restart or any cross-process channel.

_Enforcement paths._ The relay enforces the ceilings per routed target. In
`mars`, every live selection path (normal intake, frozen preflight, operator-quota
selection) projects the operator limits and active holds into the quota pools;
ordinary account-observation pools close admission when the ceiling is reached or
unverifiable. A pool closed by an operator limit is marked `limit_closed` (distinct
from `exhausted`): it fails closed, or degrades only to its explicitly authorized
alternatives, exactly like an exhausted source, and ordinary selection never
routes spend outside that authorization.

**Cross-account totals.** `mars account usage` and `list_account_usage` return
per-provider totals grouped by compatible `(unit, window label, quota scope)`
bucket. Units, windows and model-specific scopes are never combined; within a
bucket local rows (distinct sources across reset boundaries) add up and provider
readings of the same window take the largest value; session and weekly windows
are separate buckets and one reservation id counts once even when recorded under
two reset boundaries. Stale
windows are counted but excluded, and an account with no usage rows at all appears
explicitly in the `unknown` group. The desktop dashboard judges hold deadlines and
window resets against its own clock, so an expired hold or a reset window stops
counting without a reload.

**Relay routing.** A route rule names a provider and every configured account of
that provider is a candidate. The router ranks eligible accounts with
`rank_accounts` (the rule's `maxUtilization` ceiling still applies per account).
Only an exactly duplicated `(provider, account)` pair is ambiguous
(`DuplicateRouteAccounts`). On an upstream HTTP 429 the relay records the throttle
for that account and retries the **same rule** against the next-best sibling
account (`RouterState::select_next_excluding`) before advancing to the next rule.
Explicit environment targets accept several accounts per provider through
indexed groups `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_<N>_*` (`N` in `1..=16`)
in addition to the unindexed default group.

**Managed targets.** `resolve_managed_account_relay_targets` keeps resolving only
the provider's selected account. `resolve_all_managed_account_relay_targets` and
`resolve_managed_account_relay_targets_with_policy` resolve, under `Auto`, every
complete `CredentialStore`-backed API-key account (`gemini-cli`, `claude-code`)
each with its own incarnation-bound lease, skipping unusable accounts but failing
closed when a provider has none; under `Pinned` only the pinned account is
resolved. Vendor-written OAuth homes are still never read.

## 5. Explicit login lifecycle

Login may target an unselected account only after a direct user action naming
that account. This exception permits adding or repairing an account. Model and
quota observation of any complete account (selected or not) is read-only and
permitted through the per-account `account.observe` form so automatic selection
has live usage for every candidate; login itself never auto-selects.

The closed operations are `login.start`, `login.status`, and `login.cancel`.
Start names the provider/account, existing incarnation when replacing material,
auth kind, and an idempotency key. Status and cancel name only the issued login
handle and its account binding. A retry with the same key and same request reads
the original attempt; changing its contents is rejected.

Login states are `waiting-for-user`, `in-progress`, `ready`, `cancelled`, `failed`,
and `unknown`. Provider-specific UI data must have a reviewed, typed projection
before exposure. Tokens, arbitrary callback URLs, and raw vendor output never
cross the interface. Any transient authorization URL or code is confined to the
explicit login UI, never logs, persisted history, or account metadata. A local
operation deadline must not be described as vendor credential/code expiry.

Ready means provisioning completed under the adapter's documented checks. It
does not prove model entitlement or quota. It never activates an account.
Status recovery, page reload, and expired handles must not restart login.
Cancellation preserves an already terminal result and must not claim vendor
revocation. Reauthentication failure leaves a truthful recoverable state.

## 6. Frozen operation lifecycle

The in-process selected-launch path uses a one-shot
`providers::launch_lifecycle::LaunchLifecycle` operation. Its immutable public
view binds a run ID, operation ID, and exact `SelectedAccountBinding`; credential
references and environment input names contain no material. Callers with run
identity construct the guard explicitly. The compatibility
`spawn_selected_launch` entry assigns a fresh operation ID within its local
process run. This identity is not a durable remote operation handle.

Service `launch.*` operations consume the same guard, with `launchServiceId` as
the run ID and the opaque operation handle as the operation ID. The guard is
created once before provider resolution and reused by idempotent retries;
its reference-only view remains internal to the service. Service stdio is
detached at the guarded spawn edge.

The guard acquires the selected-use lease before adapter declaration or store
resolution. Optional monotonic expiry and pre-spawn revocation are checked
before resolution and again at the spawn edge. Revocation and spawn share an
admission lock. Expiry governs admission, not an already-running child's
lifetime. Adapters declare inherited credential input names; each must be
removed or replaced from the selected store. Their existing home confinement,
authentication clearing, and child-only environment actions remain in force.
This is an explicit adapter contract, not a scan of all ambient credentials.

Refusal, spawn failure, confirmed normal/nonzero exit, and confirmed cancellation
finalize once. `LeasedChild::cancel` kills only its owned child and waits for
exit. Wait failure or abandoned custody with unknown exit retains the use lease
and reports `ExitUnknown`, without claiming cancellation or finalization. The
existing account mutation barrier continues to refuse replacement during use.
The root Grok external executor transfers that lease to the same closed operation
without a gap. It opens the selected vendor-home capability during guarded
construction, checks expiry/revocation before runner dispatch, and records only
run/account identity, inherited-input names, and lifecycle state in public run
metadata. A confirmed empty process tree is required to finalize normal/nonzero
exit or cancellation; unconfirmed preflight or target cleanup retains custody.
Setup deadline exhaustion and tee conflicts are confirmed pre-release refusals;
they do not create unknown-child custody or erase an earlier uncertain child.
The outer selected-use lease also remains held until launch-authority teardown,
covering retained credential descriptors and later reporting after child exit.
Restored metadata cannot recreate live custody or authorize finalization.

Active-child rotation or revocation must use the existing cancellation path and
wait for confirmed exit before replacing/deleting the account incarnation. An
admission revoke cannot cancel an active child. The account mutation barrier
refuses replacement while that child or an unknown-exit lease remains active.
The closed service launch path uses asynchronous cancellation
requests through the same child custody; a successful signal alone cannot
release the lease or finalize the guard.
This does not introduce a credential rotation service. Coordinated credential
rotation/revocation, durable recovery, work-proposal operation dispatch, and
equivalent root-executor lifecycle integration for the other provider-specific
account paths remain separate work. Synthetic fixtures do not qualify a real
provider account or replace provider-specific acceptance.

The initial operation kind is `work-proposal`: one fresh proposal turn, with no
provider-owned workspace mutation, nested orchestration, or independent review.
The adapter must establish the provider's tool restrictions before advertising
this kind. A later `reset-probe` kind has a fixed small inference request and
cannot propose workspace actions. It is not enabled by this document.

| Operation           | Closed input and effect                                                                                                                                                                                                                     |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `operation.prepare` | Exact selection binding, operation kind, model ID, reasoning effort, prompt/context payload, complete caller policy digest, local admission requirements, and an idempotency key. Validates and durably records intent; no model inference. |
| `operation.start`   | Issued operation handle and immutable binding digest only. Revalidates the selection/account and begins at most the one prepared operation.                                                                                                 |
| `operation.status`  | Issued operation handle and binding digest only. Returns known state; never launches or retries a provider turn.                                                                                                                            |
| `operation.cancel`  | Issued operation handle and binding digest only. Requests cancellation of that operation; cannot retarget it or cancel another account's work.                                                                                              |

Prepare returns an opaque handle and a digest binding every accepted request
field, authority, caller identity, account incarnation, and selected revision.
The digest's canonical encoding must be part of the wire schema. A digest is an
integrity join, not a quality certificate or proof of provider containment.
Reusing an idempotency key with different request content is a refusal.

MARS records its exact request intent and reserves resources after prepare and
before start. Start acquires the account-use lease and rechecks selection and
incarnation under the shared registry lock. It records durable dispatch admission
while still holding that lock. This record is the acceptance point: selection
changes and material replacement cannot slip between revalidation and admission.
A mismatch before this point refuses start without inference. After admission,
the registry lock may be released, but the incarnation lease protects material
through child use and recovery. A later manual switch affects future admissions,
including when the accepted child has not yet started. Status/cancellation of an
accepted operation may still be resolved after selection changes, without probing
the newly selected account or starting another inference.

States are `prepared`, `running`, `completed`, `refused`, `cancelled`, and
`unknown`. State alone is insufficient for accounting: results also distinguish
`not-started`, `possibly-started`, and `finished` dispatch outcomes. A cancellation
request or local timeout is not proof that remote work stopped or consumed zero.

The authority must durably record the dispatch decision before effectful start.
A repeated start cannot create another child or turn. Lost replies, restart, or
an uncertain provider outcome retain the same operation identity. The client
may query status; it must not invent a new key and replay automatically. If
recovery cannot prove the state, report unknown and refuse automatic restart.
Detected state loss, corruption, or rollback requires explicit recovery; ordinary
authenticated files alone cannot detect every coordinated storage rollback.

Completed results contain the structured proposal and separately sourced usage
when available. Unknown or partial usage remains explicit; cumulative snapshots
must not be summed. MARS must durably retain any authenticated observed lower
bound before continuing and settle conservatively after an ambiguous outcome.
A release is not a claim of actual zero usage. Known token counts do not imply
known monetary cost. Results exceeding local bounds are not applied as proposals.

Local admission, output, and deadline limits are not provider-enforced spending
ceilings. A caller requiring a hard provider ceiling must be refused unless the
adapter has independently established that enforcement. No capacity, price, or
enforcement guarantee is invented to satisfy admission.

## 7. MARS quality and review boundary

The complete policy includes the exact account/model/effort binding, caller
resource constraints, guardian behavior, actual validator requirements, and
review topology. MARS freezes these inputs for its operation and joins later
evidence by actual run, assignment, and candidate identity. A model label alone
is not a policy identity with execution authority.

The manager provides account facts and operation results. MARS's evaluator
retains its hard quality floor and the conjunction of caller resource limits.
Catalog availability creates neither certified quality nor cost evidence. The
evaluator may return no feasible candidate. Any model optimization stays within
the account chosen for that operation (by the provider's `Auto` ranking or its
`Pinned` account) and is frozen at admission; account choice is made by the
manager's usage-aware selection, never by the MARS quality evaluator.

A manually requested route is distinct from optimizer certification. It may run
only when the actual caller policy permits uncertified manual execution. Missing
required certification remains a refusal. Every proposal still passes the real
MARS guardian and configured independent review; manager success must not
substitute for a role-specific report, candidate review, or publication gate.

## 8. Later reset actions and provider coverage

The requested 5-hour and 7-day actions are independent explicit opt-ins. A future
scheduler must bind each action to the chosen account/incarnation/revision,
model, observed provider window, and durable operation identity. It must use the
same operation engine and account checks, not a second inference path.

No action fires from an unknown/stale signal, a subscription label, login time,
or a locally assumed reset schedule. Selection change or authentication failure
pauses the action. Restart, duplicate observations, and ambiguous outcomes cannot
replay it. The UI must not claim that the inference resets or replenishes quota.
Automatic selection only spreads load across the user's own registered accounts
by usage and reset timing and honors every provider-reported cooldown; it is not
a rate-limit bypass, and no reset action is an account-rotation trick.

GitHub Copilot requires a researched adapter. Existing Gemini OAuth does not
establish Google AI Pro model access or quota. These capabilities remain
unsupported until provider-specific evidence and tests exist. Account cards,
visible selection, login progress/cancellation, and clear model/quota/error
states are the UX goals.

## 9. Implementation acceptance

### Closed service-owned launches

The authority advertises `launch.start`, `launch.status`, and `launch.cancel`
separately from the unadvertised work-proposal `operation.*` lifecycle. A start
request contains only `authorityId`, `serviceId`, an exact selected `binding`
(provider, account, incarnation, selection revision), and `idempotencyKey` in
addition to the versioned envelope. `serviceId` is the `launchServiceId` from
`authority.describe`. Status and cancel require the same authority/service and
the opaque returned handle. The caller is the socket's authorized OS user;
requests cannot supply caller identity, programs, arguments, environment, or
credential references.

The service atomically acquires the selected-use lease before resolving the
adapter-declared command or material. It owns the child and lease independently
of every client connection. Stdio is detached; responses contain only the
handle, state, PID, exit code, and a closed failure code. Cancel signals the
owned child and remains `cancelling` (or `outcome-unknown` on an uncertain wait
or signal) until exit is confirmed. Only confirmed exit releases the lease.
Deletion, replacement, and selection changes retain the registry's existing
barriers.

The accept loop dispatches connections to at most 16 workers. When that cap is
full, additional connections close without dispatch or a response. A blocked
lookup occupies its worker while other admitted connections can status/cancel
existing operations. Uncertain waits stop background polling but retain child
and lease custody in the operation row for later status/reconciliation.

Identical start retries return the original operation, including terminal spawn
failure, exit, and cancellation. Reusing a key with a different binding refuses.
Terminal records are retained for the listener's lifetime; at 1,024 records the
service refuses new operations instead of evicting retry protection. A lost
response or disconnect never cancels or launches again. A service restart
changes `launchServiceId`: an old start cannot be replayed against the new
instance, and lost operations require reconciliation rather than a new key or
automatic replay. These records are in memory, not durable recovery evidence.

The desktop uses these operations for socket-backed authorities. Its webview
receives only the opaque handle and closed process status; status and cancel
accept only handles retained by that desktop process. The native client keeps
the original authority/service identity and freezes a pending start's binding
and retry key until a reply is confirmed. A lost start reply can be recovered
by retrying Launch without spawning again. Status/cancel disconnects preserve
the last confirmed status and never imply exit or cancellation. References
survive page navigation, but are not durable across desktop process restarts.
The in-process desktop path continues to use leased child custody.

Confirmed `access-denied`, `busy`, or `unavailable` start refusals occur before
the retry key is recorded. They discard the pending desktop snapshot so a later
Launch discovers the current service identity and uses a fresh key. Unconfirmed
transport replies, invalid launch-status results, and `state-unavailable`
errors retain the original binding and key because dispatch may have occurred.

The existing provider-wide registry barrier still refuses future-selection
changes while a launch uses that provider. Narrowing that barrier to permit
selection-only changes without replacing active material remains separate.

Before enabling a client, review the complete wire schema and its closed
provider-specific projections, transport bounds, identifier encoding, and
idempotency/recovery rules. The native service must be shared with desktop
commands rather than introducing credential logic into the webview.

Synthetic tools, credentials, and injected roots must demonstrate:

- Unauthorized/malformed requests are refused before credential or provider
  access; metadata exposes no credential, path, or raw provider error.
- Concurrent selection updates preserve settings; stale revision, account
  replacement, and cross-authority requests refuse without dispatch.
- Concurrent replacement login/deletion and start cannot cross the admission
  point with inconsistent identity: either replacement wins and start refuses,
  or admitted use retains its incarnation and replacement waits/refuses. A later
  manual selection change leaves that admitted operation's binding intact.
- Login requires explicit action, does not auto-select, survives status recovery
  without replay, and preserves truthful failure/cancellation state.
- Under `Pinned`, only the pinned account is invoked; under `Auto`, only a
  complete account of the provider is ranked and invoked, and a verified usage
  ranking (never fabricated quota) decides the order. Authentication errors,
  missing models, and transport failures never fall through to another account;
  only an upstream HTTP 429 fails over to the next-best sibling account, which is
  recorded as a throttle for the failed one.
- Lost replies and process death cannot duplicate dispatch or understate an
  already observed usage floor; proposals remain unapplied on uncertain results.
- The genuine MARS consumer retains resource admission, guardian, and review
  gates, with unsupported or missing evidence reported accurately.

The reset scheduler, additional providers, and Windows transport require their
own corresponding acceptance tests before advertisement. Follow
[TESTING.md](TESTING.md) and keep any real-account acceptance check separate from
the credential-free automated suite.
