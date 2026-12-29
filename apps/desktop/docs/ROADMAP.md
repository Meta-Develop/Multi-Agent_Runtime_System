# Roadmap

The [MARS product roadmap](../../../README.md#roadmap) sets the P0 local-first
isolated execution workflow on Linux, macOS and Windows, the P1 workbench and
multi-provider scope, and P2 persistent server offload and distributed remote
execution as future work. These milestones track the underlying account adapters
and credential lifecycle.

Milestones are sequenced by dependency, not by ambition. The ordering follows
one rule: **nothing writes to a user's config until the thing that restores it
works.**

Requirement ids refer to [`SPEC.md`](SPEC.md). Provider ordering and its
justification are in [`PROVIDER_MATRIX.md`](PROVIDER_MATRIX.md).

---

## M0 — Foundation ✅

**Goal.** A repository that builds, a specified product, and an adapter contract
worth implementing against.

- Tauri v2 + React + TypeScript skeleton that builds and runs.
- `ProviderAdapter` and `CredentialStore` contracts defined.
- Five adapter modules registered, each carrying its researched config paths.
- Full documentation set: spec, architecture, security model, research notes,
  ADRs.
- CI on Linux, macOS, and Windows.

**Exit criteria.** `npm run typecheck`, `npm run lint`, `cargo check`,
`cargo test`, and `cargo clippy -D warnings` all pass in CI on all three
platforms.

---

## M1 — Safe foundations ✅

**Goal.** The machinery that makes writing to someone's config defensible.

Satisfies: `FR-3`, `NFR-1`, `NFR-4`.

- Backup subsystem: timestamped snapshots over `config_paths()`, restore,
  retention with a never-prune floor.
- Atomic write helper: temp file, `fsync`, rename.
- `CredentialStore` implemented for the OS keychain on all three platforms.
- Encrypted-file fallback with passphrase derivation.
- Secret redaction proven by test, including the fixture-leak grep.

**Exit criteria.** A forced failure at any point during a simulated switch
leaves the fixture tree byte-identical to its pre-switch state. No secret
appears in any log, error, or diagnostic under test.

---

## M2 — First adapters: Codex CLI and Grok CLI

**Goal.** Prove the contract end to end on the two providers whose credential
state is a single readable document.

Satisfies: `FR-1`, `FR-2`, `FR-4`.

The Grok implementation item is resolved, but M2 remains incomplete because the
Codex switch and Grok launch path still need real vendor/account proof.

Done:

- Codex CLI: read, list, add via isolated `codex login` (`CODEX_HOME` at
  a per-account directory), switch by replacing the live `auth.json`
  behind a restorable backup, delete a stored copy without signing out.
  Maturity remains `experimental`. The adapter does not switch by
  relocating `CODEX_HOME` at launch, and it does not claim the vendor
  accepts a copied credential.
- Grok CLI: read and list signed-in OIDC identities, detect the official CLI,
  and manage retained vendor homes. Selection is non-secret metadata; an
  app-owned child receives the selected `GROK_HOME` and has inherited
  `GROK_AUTH_PATH` removed. The application does not relocate, copy, rewrite,
  back up, or delete `auth.json`.
- Accounts page: add, list, switch, and delete, gated on
  `ProviderDescriptor.capabilities`, with confirmations. It distinguishes the
  active tool identity from the account selected for an app-owned launch.
- Adapter contract suite over the registry, including a capability
  guard.

Still open:

- Real Codex and Grok checks in which each tool reports the expected identity.
  Grok's pinned first-party source is `[verified-source]`, but that does not
  claim the local binary matches that revision.

**Exit criteria.** A real switch on a real machine, verified by the tool
reporting the expected identity, with a working restore. Both adapters at
`experimental`. Both descriptors are `experimental`; local fake tests cover
the implementation, but the real vendor/account checks have not been run.

---

## M3 — Claude Code and Gemini CLI

**Goal.** The two-file switch, and the file-free switch.

Satisfies: `FR-1`, `FR-2` for two more providers.

- Claude Code: surgical read-modify-write of the identity fields in
  `~/.claude.json` and `.credentials.json`, preserving `projects`,
  `mcpServers`, and machine state, atomic across both files.
- Gemini CLI (frozen in legacy maintenance): API-key accounts via
  `GEMINI_API_KEY`. OAuth add uses in-app Google loopback to write an isolated
  `GEMINI_CLI_HOME` with managed `oauth-personal` settings. Listing may include
  a read-only live `gemini-cli-on-disk` row. The existing API-key and isolated
  OAuth code is preserved. The freeze ends live qualification and feature
  development and excludes OAuth file-swapping in the live `~/.gemini` home.
  Google transitioned consumer Gemini CLI access to Antigravity CLI on 2026-06-18.
  See [Gemini CLI research §6a](research/gemini-cli.md#6a-google-ai-pro--subscription-entitlement).

M3 is partial. Claude Code isolated add and the two-file switch are
implemented with the safety bar: a paired backup, a durable journal with
process-death recovery, fail-closed lock and process checks, surgical
preservation of every other field, failure injection across write and recovery
phases, and the `FR-2` write scope. Vendor acceptance of a copied credential
is untested.

Gemini API-key account management is implemented through
`CredentialStore` and non-secret launch selection. Gemini OAuth add writes
only a managed home; launch sets `GEMINI_CLI_HOME` and
`GOOGLE_GENAI_USE_GCA=true`. Listing can show the live on-disk OAuth identity
as a read-only row. Neither path writes or swaps the live `~/.gemini` tree.

**Exit criteria.** Claude Code switch preserves every machine-scoped field,
proven by fixture diff. Gemini API-key switching works without touching a file.
Those criteria are met.

---

## M4 — Quota visibility ✅

**Goal.** Show what is actually knowable, and nothing more.

Satisfies: `FR-5`, `NFR-8`.

- Quota collection per adapter, returning empty where no signal exists.
- Dashboard with list and grid views, plan labels, reset times, error states.
- Explicit "no quota signal available" rendering — never a fabricated number.

Verified signals are limited to these sources:

- Codex CLI: a bounded rate-limit probe of the user's `codex` binary (primary
  and secondary windows plus a plan label), keyed to the managed or ambient
  account it was run for. It returns no signal when `auth.json` or the binary
  is absent.
- Live relay responses: recognized OpenAI-style `x-ratelimit-*` and Anthropic
  `anthropic-ratelimit-*` response headers, recorded as `header`-sourced
  snapshots. Conflicting or malformed header sets are discarded rather than
  partially trusted.
- Antigravity CLI: a bounded `agy usage --json` run in each managed account's
  own `HOME`, one snapshot per enabled quota bucket and window. Empty on a
  missing binary, non-zero exit, timeout, oversize or unparseable output.
- Mistral Vibe: the monthly budget from Mistral's billing API for OAuth
  accounts, read with the account's own `oidc_tokens.json` bearer and sent only
  to pinned Mistral origins. Empty on any failure.

- GitHub Copilot: `GET https://api.github.com/copilot_internal/user` with each
  stored account's own token, read through the credential store by the
  store-aware quota hook. One `monthly` snapshot per bounded bucket
  (`premium_interactions`, `chat`, `completions`; `unlimited` buckets skipped)
  plus a plan label. Empty without a credential, and a malformed, oversize or
  failed response fails closed.
- Claude Code: a live `/api/oauth/usage` probe with the account's own OAuth
  bearer, in addition to the plan label.
- Gemini CLI: a live Code Assist `retrieveUserQuota` probe with the account's own
  OAuth credential.

The Antigravity, Vibe and Copilot signals are ported from the orchestrator
crate's parsers or, for Copilot, from the response shape CodexBar consumes
`[verified-source]` / `[inferred]`, and are tested against fixtures and fake
transports only; no live vendor run has qualified them. The Claude Code and
Gemini CLI probes are likewise exercised against fakes.

Grok CLI and Cursor report no numeric signal. Observations live in `ObservedQuotaCache`
(512 entries; entries without a reset time expire after 15 minutes), which also
tracks 429 throttle deadlines. A cache opened with persistence writes verified,
incarnation-bound snapshots and 429 cooldowns through to the secret-free
`usage-ledger.json` (atomic, locked reload-merge-write, with per-incarnation
invalidation watermarks), so a restart never loses them; the disposable
`ObservedQuotaCache::new()` stays in-memory. Local consumption, holds and
settled receipts are likewise durable in `account-usage.json` (see
`SPEC.md` and `MARS_INTEGRATION.md`). There is no refresh scheduler. Absent,
failed, stale, or malformed data renders as "no signal" or a failure and gates
quota-limited routes closed; it is never converted to a number.

**Exit criteria.** Every provider either shows a sourced number with its
`capturedAt` age, or states that it publishes no signal. Met. Codex and relay
headers are exercised against fakes; no real vendor account was used to verify
a live quota value.

---

### Multi-account usage and quota management (issue #1232)

Delivered on top of M4/M6: durable per-account quota snapshots and cooldowns,
usage/reset-based Auto selection with an explicit pin override, `mars account
usage`, live probes, and the Desktop usage panel; plus durable local consumption
and active reservations with explicit provenance, per-account soft/hard
thresholds and reserve floors with exact warnings, enforcement in relay routing
and optimizer quota pools (a limit-closed pool is distinct from an exhausted one
and never fails over outside its authorized alternatives), authenticated,
allowlist-redacted state documents, per-workspace attribution with estimate
labelling, settlement-time reconciliation, and bucket-grouped cross-account totals
in the CLI and Desktop.

Not covered: usage outside MARS/CAM against the same account stays unobserved
until a probe or relay header refreshes it, and providers that publish no signal
still show "no signal" — nothing is estimated for them. A provider without a
verified, unexpired utilization signal cannot prove a configured hard ceiling or
reserve floor, so selection fails closed (`LimitUnverifiable`) instead of treating
the limit as unenforced; a soft-only configuration merely warns. Desktop does not
yet edit limits in the UI (the `set_account_limits` command and `mars account
limits` do).

## M5 — Relay

**Goal.** One local endpoint, three dialects.

Satisfies: `FR-6`, `FR-8`, `FR-9`.

- Loopback HTTP listener with per-dialect path prefixes.
- OpenAI ⇄ Anthropic ⇄ Gemini translation, non-streaming then streaming.
- Image-generation passthrough with size and quality controls.
- Reasoning-budget mapping, with explicit errors on unmappable fields.
- Non-loopback binding gated on an auth token, enforced and tested.

M5 is partial. The implemented subset has six ingress paths, all 12 ordered
non-streaming text-format pairs, and 76 golden cases. Supported streaming routes
translate event by event, including upstream OpenAI Responses SSE streams
(`response.created`, `response.in_progress`, text/function-call deltas,
`response.function_call_arguments.done`, `response.completed`, and
`response.incomplete`) translated to Chat Completions, Anthropic Messages, and
Gemini targets. Consistent with non-streaming Responses translation,
`output_item.added` items of `type: "reasoning"` (and other non-`message` /
non-`function_call` item types) fail closed because target dialects lack a
lossless counterpart. Cross-dialect streaming requests from OpenAI Responses (whose
target response stream would be OpenAI Responses) and cross-dialect streaming
targets into OpenAI Responses remain explicit errors because the relay never
buffers generated content. Gemini-target tool-call streams that would require
partial argument assembly are also rejected. Image translation is limited to
OpenAI Images and Gemini; Anthropic image endpoints are rejected.

Opt-in managed-account target resolution (`resolve_managed_account_relay_targets`)
bridges `Complete`, selected `CredentialStore`-backed API-key accounts
(`gemini-cli` pinned to `https://generativelanguage.googleapis.com/` and
`claude-code` pinned to `https://api.anthropic.com/`) into incarnation-bound,
`SelectedUseLease`-backed `RoutedRelayTarget` instances so live response-header
quota observations and 429 cooldowns stay scoped to the exact account
incarnation. Desktop users opt in explicitly via `allowManagedApiKeyTargets` in
`relay-settings.json` (exposed as a default-off checkbox on the Relay page,
restricted to local in-process account authorities); vendor-written OAuth homes
(`StoredAccountMaterial::VendorHome`) are explicitly refused without extraction,
and headless `cam-relay` fails closed if `allowManagedApiKeyTargets` is enabled.

`FR-9` is implemented in the core relay and both UI surfaces: a persisted user
default reasoning budget (`relay-settings.json`, edited on the Relay page) and
an optional per-route override (`route-rules.json`, edited on the Router Rules
page). Precedence is an explicit field in the inbound request, then the route
override, then the user default. Image routes reject reasoning settings
explicitly. Both documents are strict schema-version-1 files; changes apply on
the next relay start. Coverage is local fake-upstream tests only.

Still open:

- A real AI agent driven through the relay against another provider. This
  check is deferred because it requires real accounts.

**Exit criteria.** Golden-file coverage for every case in
[`TESTING.md`](TESTING.md) §5, and a real AI agent driven through the relay
against a different vendor's account. The golden-file criterion is met; the
real-account criterion is deferred.

---

## M6 — Routing ✅

**Goal.** Spend the right account's quota.

Satisfies: `FR-7`.

- Ordered rules: model pattern → provider + upstream model.
- Quota-gated rules, using M4's signals.
- Failover on rate-limit responses, with throttle-until tracking.
- No implicit fallback: an unmatched request errors.

Rules use case-sensitive exact or one trailing-`*` model match and select a
provider plus target model. The native core stores the ordered document
atomically in versioned `route-rules.json`; changes apply on the next relay
start. Each selected provider must resolve to exactly one configured account
target. Quota gates fail closed when M4 data is absent, failed, malformed, or
irrelevant.

Fallback occurs only after HTTP 429. Translation, network, and non-429 failures
do not advance to another rule. The throttle deadline is the later usable
numeric `Retry-After` or M4 reset, or 60 seconds when neither is available.
Routed requests strip client credential and account-selection headers before
injecting only the selected target authentication. The desktop path ignores the
legacy singleton target variables.

**Exit criteria.** A rate-limited account demonstrably fails over, and no
request is ever served by an account no rule selected. Met by local fake
acceptance tests; no real credential was used.

---

## M7 — Cursor, and packaging

**Goal.** Close the initial provider set and ship installable artifacts.

Satisfies: `FR-10`, and `FR-4` for Cursor.

- Cursor: detection and read-only support. Switching only if and when its
  credential store becomes `[verified-local]`.
- Signed Windows NSIS installer, macOS `.dmg` for both architectures, Linux
  `.deb` / `.rpm` / AppImage, Docker image for the headless relay.
- Release workflow producing checksummed artifacts.

M7 is partial. The headless relay binary `cam-relay` (`crates/account-manager/src/bin/cam_relay.rs`)
and a multi-stage `Dockerfile` that builds it are implemented; see the README
for usage. `cam-relay` binds loopback by default and refuses a non-loopback bind
unless `--allow-non-loopback` is given and a non-empty auth token is read from
an environment variable. It runs `--mode routed` by default and never falls back
to the legacy singleton target unless `--mode fixed` is explicit. It reads no
`CredentialStore` or vendor account home. Black-box tests cover validation, secret
redaction, live forwarding, bearer authentication, and SIGTERM/SIGINT shutdown.
The image has not yet been built or published by CI.

Cursor detection and read-only Cursor CLI account listing through
`cursor-agent status` are implemented. The adapter is `experimental`, masks the
reported identity, and advertises no capabilities. Adding, switching, and
deleting remain blocked until the credential store and write path are
`[verified-local]`.

The `macos-dmg-preview` CI job builds unsigned preview `.dmg` artifacts for
`aarch64` and `x86_64` on `macos-latest`, with verified `SHA256SUMS.txt` manifests
and 7-day workflow-artifact retention. `scripts/ci/verify_workbench_release.py`
verifies synchronized version parity across all MARS Desktop manifests,
lockfiles, Tauri/deny configs, and Nix wrapper, enforces `apps/desktop/Dockerfile`
and `Dockerfile.dockerignore` build-input and non-root/no-secret invariants, and
generates/verifies fail-closed `SHA256SUMS.txt` manifests;
`.github/workflows/account-manager-release.yml` provides a manual
(`workflow_dispatch`, `contents: read`) unsigned staging workflow covering the
`cam-relay` container image, macOS `.dmg`, Linux `.deb`/`.rpm`, and portable
Windows staging artifacts. Neither job's existence establishes a successful CI
run or real-Mac acceptance. Signed/notarized macOS releases, signed Windows NSIS
and Linux AppImage installers, a published multi-architecture container image,
and automated signed release publication remain open. Real-Mac installation,
Keychain, and account-authority verification also remain open.

Onboarding note: under the [product roadmap](../../../README.md#roadmap) P0,
Windows setup should guide the WSL2 prerequisite alongside agent CLI setup. This
guidance is planned and does not change the M7 status above.

**Exit criteria.** A user can install from a release artifact on each platform
and complete a switch. Not met.

---

## Antigravity CLI, Mistral Vibe and GitHub Copilot

**Antigravity CLI (`agy`)** is the active Google CLI successor. Its native CAM
adapter (`antigravity-cli`, Experimental) is implemented: each account is an
isolated `HOME` that `agy login` populates under `.gemini/antigravity-cli/`,
selection sets only `HOME` for an app-owned child, and forgetting metadata
retains the home. The operator's own session may list as a read-only
`antigravity-cli-on-disk` row. Live quota comes from a bounded
`agy usage --json` run in the account's home.

**Mistral Vibe (`vibe`)** has a native adapter (`vibe-cli`, Experimental) with
two account kinds. OAuth accounts are an isolated `VIBE_HOME` (launch sets it
and removes inherited `MISTRAL_API_KEY`); API-key accounts live only in the
credential store and are injected as `MISTRAL_API_KEY` at spawn time. Live quota
is the monthly billing budget for OAuth accounts.

**GitHub Copilot (`copilot`)** has a native adapter (`github-copilot`,
Experimental). Every account is a GitHub token held only in the credential store:
an OAuth account runs a GitHub device flow natively (`mars account add copilot`,
code printed to stderr) and a token account imports `COPILOT_GITHUB_TOKEN`,
`GH_TOKEN` or `GITHUB_TOKEN` by variable name. A launch injects the token as
`COPILOT_GITHUB_TOKEN` and removes inherited `GH_TOKEN` and `GITHUB_TOKEN`. Live
quota comes from `/copilot_internal/user`, an undocumented endpoint, read through
the new store-aware `quota_and_plan_for_account_with_store_and_deadline` hook that
`mars account usage --refresh` and the desktop refresh both reach. The desktop
form imports a token from the parent process; the device-flow code is shown only
in a terminal.

These are covered by the shared adapter-contract, quota-visibility and
launch-contract suites and by dedicated `antigravity_accounts`, `vibe_accounts`
and `github_copilot_accounts` suites that use only fixtures, a fake `agy`, and
injected billing, usage and device-flow transports. They are **not** qualified
against a real vendor account: isolation, login flags, and usage/billing shapes
are `[verified-source]` or `[inferred]` only. Physical acceptance remains
pending.

The Providers page also shows `agy` installation and sign-in guidance without
other tooling.

---

## v1.0

Every `FR-*` either satisfied or explicitly deferred with a recorded reason;
every `NFR-*` satisfied; adapters honestly labelled; documentation matching
behaviour.

## Beyond v1

Windsurf, OpenCode, Aider, and Cline adapters.
Profiles that switch several tools at once. Optional encrypted export for moving
accounts between the user's own machines. A runtime plugin system, only if a
credible sandbox for third-party adapter code exists — see
[`adr/0002-provider-adapter-plugin-architecture.md`](adr/0002-provider-adapter-plugin-architecture.md).
