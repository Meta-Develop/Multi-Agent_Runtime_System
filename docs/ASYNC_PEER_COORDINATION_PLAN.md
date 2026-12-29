# Run-Scoped Asynchronous Peer Coordination Plan

> **Status** — Phase 1 opt-in bounded peer-advisory sharing for concurrent
> `researcher` exploration shards is **implemented** over `MessagingBroker` and
> `AssignmentMessagingServer`. Phase 2 (writable waves) and Phase 3
> (matched-commit evaluation and gated adoption) remain future work on the
> [product roadmap](../README.md#roadmap). See
> [Run-Scoped Orchestration](RUN_SCOPED_ORCHESTRATION.md) for general
> orchestration behavior.

## Motivation and architectural thesis

MARS uses a vertical hierarchy (`O2 -> O1 -> Terminal`) to decompose work up
front, assign disposable Git worktrees and enforce exclusive path and semantic
claims. Candidate-bound validation, independent audit and exact-candidate merge
gates let the supervisor accept the result it actually reviewed and tested.

In an unfamiliar codebase, a root-cause investigation or a multi-shard research
task, the useful division of labor often becomes clear only after work starts.
A lane that rules out a cause or locates the defining interface can share that
evidence while sibling lanes can still use it to avoid duplicate work.

Cooperative multi-agent RL research such as
[s³: Simple Scaling of Swarms via Cooperative Multi-agent RL](https://arxiv.org/abs/2611.08615)
shows how agents can learn when
to work independently, share findings and read peers' messages using minimal
`message` and `read_messages` primitives. As models get better at organizing
their own collaboration, brittle prompt-level role scripts offer less value.
Model weights alone cannot enforce OS and worktree isolation, exclusive claims,
admission and quota limits, candidate-bound validation or O2 and human merge
authority.

**Separate soft peer coordination from hard runtime control.** Agents can
share bounded advisory discoveries asynchronously. MARS retains isolation,
claim, budget, audit and merge authority.

## Existing MARS building blocks

- [`messaging.rs`](../crates/mars/src/messaging.rs) and
  [`messaging/envelope.rs`](../crates/mars/src/messaging/envelope.rs) implement
  the authenticated, durable, append-only `MessagingBroker` and bounded message
  records. A `GovernedChannel` has explicit `members` and `publishers`.
  The broker enforces `MessagingLimits` and credential-substring exclusion,
  resolves sender roles against the hierarchy ledger, and delivers at least
  once until a durable `acknowledge` succeeds.
- [`supervise/messaging_bridge.rs`](../crates/mars/src/supervise/messaging_bridge.rs)
  and [`messaging/transport.rs`](../crates/mars/src/messaging/transport.rs)
  provide a per-Run authenticated store (`messaging.jsonl` and
  `messaging.jsonl.tail-anchor`), process-local credential custody and
  per-assignment loopback IPC. `AssignmentMessagingServer` exposes a launch
  binding through `MARS_MESSAGE_ENDPOINT` and `MARS_MESSAGE_TOKEN`.
- [`external_agent.rs`](../crates/mars/src/external_agent.rs) describes the
  existing low-level assignment operations: `send_direct`, `create_channel`,
  `publish_channel`, `receive_next`, `receive_next_from_channel`, and
  `acknowledge`.
- [`supervise/assignment_execution.rs`](../crates/mars/src/supervise/assignment_execution.rs)
  skips the ordinary `AssignmentMessagingServer` binding when
  `codex_managed_readonly_continuation_enabled()` is true. Phase 1 wires opt-in
  scoped peer bindings, automatic channel provisioning for concurrent
  `researcher` shards in `sharded_exploration`, typed advisory payloads,
  authenticated persisted `PeerAdvisoryLimits`, bounded unread batches, and
  chatter/health reporting into supervisor orchestration events and the
  swarm-health circuit breaker.

## Protocol and runtime invariants

- **Single Top Authority (Single O2).** Peer messages carry observations or
  questions. They cannot spawn agents, change plans, bypass
  `EscalationProposal`, override Run budgets or confer merge, apply or
  publish rights.
- **Strict write and claim isolation.** Messages cannot widen or transfer
  exclusive path or semantic claims (`sync`/`coord`). `researcher` and
  `auditor` assignments retain read-only confinement, the zero-diff requirement
  and independent command-transcript audit. A path or symbol in a message
  remains a reference within those constraints.
- **Supervisor-mediated sandbox boundary.** Every delivery passes through
  supervisor-owned loopback IPC (`AssignmentMessagingServer` and
  `MessagingBroker`). The feature grants zero direct peer-to-peer sockets and
  zero cross-worktree filesystem visibility.
- **Audited, Run-scoped persistence.** The authenticated Run messaging store
  holds peer messages and delivery records under the existing artifact
  lifecycle and retention policy (`mars artifacts prune`). Peer messages stay
  out of tracked repository files and external remotes.
- **Bounded chatter and circuit-breaker backstop.** Layer per-lane and per-Run
  message-count, payload-byte and unread-batch caps on `MessagingLimits`.
  Refuse over-limit requests and feed sustained limit pressure into the
  swarm-health circuit breaker. An affected wave may continue independently
  only where existing safety gates permit. A Run-level trip still closes
  admission and drains active assignments under the existing policy.
- **Secret and path hygiene.** Preserve fail-closed credential-substring
  exclusion and require host-path redaction before persistence and cross-lane
  delivery. Validate structured paths as repository-relative and reject input
  that cannot be sanitized safely.

## Proposed minimal surface

The supervisor provisions an opt-in `GovernedChannel` per eligible wave, for
example `peer-advisory/<wave-id>`. It derives explicit `members` and
`publishers` from admitted assignments and binds each participating
assignment's IPC to the channel. Agents receive the binding from the
supervisor. Membership and addressing require no peer-ID guessing, and agents
cannot grant themselves access or create channels through this surface.

- **`message`** publishes a typed advisory with a required `kind` (`finding`,
  `dead_end`, `coverage_update` or `question`) and a concise `body`. Optional
  `paths` and `symbols` identify repository-relative locations and code
  symbols. Optional `evidence_refs` point to evidence the receiver can access
  within its assignment, carrying no additional access rights.
- **`read_messages`** returns a batch of unacknowledged messages for the bound
  channel, with strict maximum messages and bytes per call. The broker records
  delivery attempts and marks messages acknowledged only on explicit
  acknowledgement. A failed or interrupted read can be retried, and recipients
  can deduplicate repeated delivery by message ID.

Publishing and reading are asynchronous. A question does not pause a wave or
require a reply, and a peer finding still needs verification within the
receiving assignment's own scope.

## Phased rollout (P2)

### Phase 1 — Read-only exploration lanes (Implemented)

Opt-in bounded peer-advisory sharing is available for concurrent `researcher`
shards in `sharded_exploration` (`peer_advisory_sharing: true` with optional
`peer_advisory_limits`; disabled by default). The supervisor provisions a
reserved `peer-advisory/<wave-id>` channel over `MessagingBroker` with
authenticated persisted `PeerAdvisoryLimits` (restored without widening on
recovery), binds each admitted researcher shard through a scoped
`AssignmentMessagingServer` exposing only `message`, `read_messages`, and
`acknowledge` on that channel, enforces repository-relative paths, host-path
rejection/redaction, secret exclusion, and strict isolation from generic
channel and `acknowledge` operations, and feeds chatter-limit pressure and run
summaries into supervisor journal events, findings, and
`SwarmHealthCircuitBreaker`. The pinned snapshot, zero-diff requirement, and
independent parent command and evidence audit remain unchanged.

### Phase 2 — Advisory sharing for disjoint execution waves

Extend opt-in channels to concurrent writable lanes, including contract-first
parallel implementation. Use them for diagnostics and environment notes.
Exclusive path claims govern writes, frozen-contract checks still gate
acceptance, and scope or contract changes require an `EscalationProposal` and
the existing supervisor approval path.

### Phase 3 — Matched-commit evaluation and gated adoption

Use `mars evaluation` and `mars eval-harness` to compare peer-channel runs with
independent sharded and best-of-N baselines from matched starting commits.
The current commands use fake providers. Use them for deterministic protocol
checks and add qualified live-provider runs for model behavior before adoption.
Hold tasks, eligible models and budgets constant. Measure duplicated reads, tokens,
wall time, acceptance rate and human interventions per accepted change. Use
the evaluation results and evidence that the invariants hold to decide whether
to enable peer coordination by default.

## Non-goals

- Replacing `O2 -> O1 -> Terminal`, `EscalationProposal`, exclusive claims or
  exact-candidate `merge preview`/`apply`.
- Training custom RL models inside MARS or requiring RL-trained small models.
  The surface targets heterogeneous frontier CLIs and can benefit as models
  gain native cooperative-RL capabilities.
- Opening direct peer-to-peer networking between sandboxes.
