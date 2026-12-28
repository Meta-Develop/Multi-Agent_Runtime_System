# MARS Desktop

Runtime workbench and account, credential, quota, relay, and routing manager for AI agents.

MARS Desktop is a pre-alpha desktop application with provider-specific
account operations. It does not offer the same switch mechanism for every
provider: Codex CLI uses a legacy configuration-file replacement, Claude Code
rewrites the live `~/.claude` identity pair, Gemini CLI and Grok CLI use
account selection for app-owned launches, and Cursor is read-only.

> **Status: pre-alpha.** All five adapters are experimental. Codex CLI can add,
> switch, and delete stored copies, but its copied-credential switch is not
> proven against the vendor. Claude Code can add an isolated vendor login,
> switch the live `~/.claude` identity pair behind a restorable backup, and
> forget a stored copy without signing out live Claude. That copied-credential
> switch is also unproven against the vendor. Gemini Google OAuth, Gemini
> API-key, and Grok accounts can be added, selected, launched, and forgotten
> through app-owned launch paths. Cursor does not implement account mutation.
> See
> [`docs/ROADMAP.md`](docs/ROADMAP.md) for what lands when, and
> [`docs/PROVIDER_MATRIX.md`](docs/PROVIDER_MATRIX.md) for what is known
> about each tool today.

## Supported providers

| Provider    | Vendor    | Auth             | Adapter status               | Capabilities                                                     | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ----------- | --------- | ---------------- | ---------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Claude Code | Anthropic | OAuth, API key   | Experimental                 | `add-account`, `switch-account`, `delete-account`                | Isolated vendor login into a managed home. Switch rewrites live `~/.claude` identity fields behind a restorable backup. Forgetting a stored copy does not sign out live Claude. Vendor acceptance of a copied credential remains untested.                                                                                                                                                                                                                                                                    |
| Codex CLI   | OpenAI    | OAuth, API key   | Experimental                 | `add-account`, `switch-account`, `delete-account`                | Replaces live `auth.json` behind a restorable backup. Vendor acceptance of a copied credential remains untested.                                                                                                                                                                                                                                                                                                                                                                                              |
| Cursor      | Anysphere | Unknown, API key | Experimental                 | None                                                             | Lists the Cursor CLI identity through `cursor-agent status`. Credential storage and switching remain unknown.                                                                                                                                                                                                                                                                                                                                                                                                 |
| Grok CLI    | xAI       | OAuth, API key   | Experimental                 | `add-account`, `switch-account`, `delete-account`, `launch-tool` | Selects a retained managed `GROK_HOME` for an app-owned child and removes inherited `GROK_AUTH_PATH`. Forgetting removes manager metadata but retains the vendor home. This does not affect Grok started elsewhere.                                                                                                                                                                                                                                                                                           |
| Gemini CLI  | Google    | OAuth, API key   | Experimental (frozen legacy) | `add-account`, `switch-account`, `delete-account`, `launch-tool` | OAuth add writes an isolated `GEMINI_CLI_HOME` via in-app Google loopback, including managed `oauth-personal` settings. Listing may include a read-only `gemini-cli-on-disk` row. Launch sets that home and `GOOGLE_GENAI_USE_GCA=true`. API-key accounts inject `GEMINI_API_KEY` only into an app-owned child. Live `~/.gemini` file-swap remains out of scope. Existing code is preserved in legacy maintenance. Antigravity CLI supersedes it. The freeze ends live qualification and feature development. |

**Antigravity CLI (`agy`)** is the active planned Google CLI provider. A native
CAM adapter is still pending. Windsurf, GitHub Copilot, OpenCode, Aider, and
Cline are planned for later through the same adapter interface.
See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## What it does

Shipped today:

- **Account operations.** Codex CLI can add, switch, and delete stored copies.
  Claude Code can add an isolated vendor login, switch the live `~/.claude`
  identity pair, and forget a stored copy without signing out live Claude.
  Gemini Google OAuth, Gemini API-key, and Grok accounts can be selected for
  app-owned launches. Gemini OAuth launch sets child-only `GEMINI_CLI_HOME` and
  `GOOGLE_GENAI_USE_GCA=true`. Gemini API-key selection injects `GEMINI_API_KEY`
  only into the child. Grok selection sets child-only `GROK_HOME` and removes
  inherited `GROK_AUTH_PATH`.
- **Listing.** Claude Code, Codex CLI, Cursor CLI, Grok CLI, and Gemini CLI can
  list their implemented account surfaces, with identities masked. Gemini may
  also list a read-only live `gemini-cli-on-disk` OAuth row.
- **Secure storage.** OS keychain first, encrypted file only as a
  fallback, for secrets this application itself stores. Stored Codex
  accounts are vendor-written files — see
  [`docs/adr/0008-vendor-written-auth-json-for-stored-codex-accounts.md`](docs/adr/0008-vendor-written-auth-json-for-stored-codex-accounts.md).
- **Quota visibility.** The Dashboard has list and grid views and distinguishes
  available, no-signal, and failed collection states. Numeric signals come only
  from the Codex CLI rate-limit probe and from rate-limit headers on live relay
  responses, held in a disposable in-memory cache. Other providers report no
  signal rather than a guess.
- **Relay.** A loopback listener exposes six OpenAI, Anthropic, and Gemini
  paths. It implements all 12 ordered non-streaming text pairs, bounded
  streaming on the routes listed in
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), and OpenAI Images to and from
  Gemini image translation.
- **Routing.** Ordered, persisted model rules select one configured account
  target per provider. Fallback occurs only after HTTP 429, and rule changes
  apply on the next relay start.
- **Reasoning budget (FR-9).** A persisted default and an optional per-route
  override are applied to relayed requests. An explicit field in the request
  wins over the route override, which wins over the default.
- **Headless relay.** The `cam-relay` binary and `Dockerfile` run the relay
  without the desktop app; see [Headless relay](#headless-relay).

Still open for v1:

- `FR-2` remains incomplete; see
  [`docs/ROADMAP.md`](docs/ROADMAP.md) for the implemented provider paths and
  remaining safety bars.
- Cursor mutation. Claude and Codex copied-credential switches remain unproven
  against their vendors.
- Relay integration with provider-selected managed accounts and the deferred
  real-agent end-to-end check.
- Installable, signed and notarized release artifacts, a published
  multi-architecture container image, and real-Mac acceptance.

The full requirement list, numbered and referenceable, is in
[`docs/SPEC.md`](docs/SPEC.md).

## Screenshots

_Placeholder — screenshots will be added once the Accounts page is
stable enough to photograph._

## Quick start

```bash
git clone https://github.com/Meta-Develop/Coding-Agent-Manager.git
cd Coding-Agent-Manager
npm install
npm run tauri:dev
```

### Building on NixOS

This repository ships a dev shell, because Tauri v2 needs `webkit2gtk-4.1`,
which most NixOS hosts do not provide system-wide:

```bash
nix develop
npm install
npm run tauri:build
```

There are no official GitHub release installers yet. On a Nix host, wrap that
Linux binary with `nix build .#coding-agent-manager` and install it with
`nix profile install .#coding-agent-manager`, or add the same flake output to
Home Manager. The hash-and-wrap steps are in
[`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md).

Full prerequisites for every platform are in
[`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md).

### Routed relay targets

The desktop relay loads persisted rules when it starts. For every provider id
named by those rules, configure one runtime environment group. Replace `<KEY>`
with the provider id uppercased and with hyphens changed to underscores:

| Variable                                              | Required | Value                                                                                                                                  |
| ----------------------------------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_URL`         | Yes      | Base URL ending in `/`, with no credentials, query, or fragment. Use HTTPS, except that HTTP is accepted for loopback hosts.           |
| `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_DIALECT`     | Yes      | One of `openai-chat-completions`, `openai-responses`, `openai-images-generations`, `anthropic-messages`, or `gemini-generate-content`. |
| `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_ACCOUNT_ID`  | Yes      | Nonempty account identifier for the provider target.                                                                                   |
| `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_AUTH_TOKEN`  | No       | Runtime-only upstream token.                                                                                                           |
| `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_AUTH_HEADER` | No       | Header name used with `_AUTH_TOKEN`. Omit it, or use `authorization`, for Bearer authentication.                                       |

A partial group fails relay startup. `_AUTH_HEADER` without `_AUTH_TOKEN` also
fails. These variables are runtime target configuration; they are not provider
adapter account-selection integration.

### Headless relay

`cam-relay` runs the same relay without the desktop app. Build it with
`cargo build --manifest-path crates/account-manager/Cargo.toml --locked --release --bin cam-relay`,
or build the container from the repository root with
`docker build -f apps/desktop/Dockerfile -t cam-relay .`. The image contains
no credentials or configuration.

Routed mode is the default and uses `route-rules.json`, optional
`relay-settings.json`, and the `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_*`
groups above (forwarding only a strict allowlist of non-credential inbound
headers and injecting upstream credentials exclusively from target
configuration). `--mode fixed` instead
uses only the legacy `CODING_AGENT_MANAGER_RELAY_UPSTREAM_*` variables (ignoring
routed document environment variables). When upstream auth is unset in
`--mode fixed` and inbound and upstream dialects match, the library relay
retains same-dialect inbound auth header passthrough: with relay bearer auth
enabled, `Authorization` is stripped while `x-api-key` and `x-goog-api-key`
still pass through; with relay bearer auth unset, `Authorization` also passes
through. There is never an implicit fallback between routed and fixed modes.
Command-line flags take precedence over variables.

| Flag                      | Variable (`CODING_AGENT_MANAGER_RELAY_` prefix) | Default       |
| ------------------------- | ----------------------------------------------- | ------------- |
| `--bind <ip>`             | `BIND`                                          | `127.0.0.1`   |
| `--port <u16>`            | `PORT`                                          | `8787`        |
| `--allow-non-loopback`    | `ALLOW_NON_LOOPBACK` (`1`/`true`)               | off           |
| `--auth-token-env <VAR>`  | `AUTH_TOKEN` is the default variable name       | `AUTH_TOKEN`  |
| `--mode routed\|fixed`    | CLI flag only                                   | `routed`      |
| `--route-rules <path>`    | `ROUTE_RULES`                                   | data dir file |
| `--relay-settings <path>` | `SETTINGS`                                      | data dir file |
| `--check-config`          |                                                 | validate only |

A non-loopback bind requires both `--allow-non-loopback` and a non-empty RFC
6750 bearer token in the named environment variable; either alone is refused.
The token is never accepted as an argument. Because `cam-relay` serves plain
HTTP without built-in TLS, terminate TLS in front of any non-loopback or remote
deployment (for example with a reverse proxy or ingress) and keep the plain-HTTP
backend on loopback (relying on Docker `-p 127.0.0.1:8787:8787` for network
isolation requires Docker Engine 28.0.0 or later, and containers on the same
Docker bridge can still reach the listener directly, so share that bridge only
with trusted peers) or a trusted private interface so bearer tokens are
protected in transit (RFC 6750 §5.2). A missing default rules or settings file
means no rules or default settings, while an explicitly named file that is
missing, invalid, or points into a managed vendor home or credential store is an
error. `--check-config` validates everything without opening a socket and prints
a secret-free summary. Standalone `cam-relay` starts with an empty in-memory
quota cache and records quota observations only from forwarded upstream response
headers (model-scoped for standard rate-limit headers, and account-wide for
unified subscription headers such as `anthropic-ratelimit-unified-*`).
Validation therefore rejects any `maxUtilization` rule that is statically
unforwardable (for example, an `openai-images-generations` route with a
per-route or default reasoning budget), is permanently shadowed by an earlier
rule (an earlier ungated rule, or an earlier same-provider, same-target-model
`maxUtilization` rule with a higher or equal ceiling, without an intervening
fallback on another reachable provider that can translate the same request), or
belongs to a provider with no reachable, forwardable ungated route from cold
start; for upstreams that emit only model-scoped headers, include a reachable
ungated route for that target model as well. The process
stops gracefully on `SIGINT` and `SIGTERM` (and `Ctrl+C` / `Ctrl+Break` on
Windows).
In a container, copy only the non-secret `route-rules.json` and
`relay-settings.json` into a dedicated staging directory (never bind-mount the
desktop application data directory itself) and ensure the non-root `relay` user
(UID `10001`) has directory search (`x`) permission on the staging directory and
read permission on both files—for example `chmod 0755` on the staging directory
with `chmod 0644` on the staged copies, `chown -R 10001` on the dedicated
staging directory, or running the container with `--user "$(id -u):$(id -g)"`
matching the host owner—because desktop-saved files use Unix mode `0600` and
Linux bind mounts preserve host ownership and permissions. Mount that staging directory read-only, supply one
`CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_*` group for every provider named in
`route-rules.json`, and bind `0.0.0.0` only together with `--allow-non-loopback`
and an auth token:

```sh
docker run --rm -p 127.0.0.1:8787:8787 \
  -e CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN \
  -e CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL \
  -e CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT \
  -e CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID \
  -e CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_TOKEN \
  -v "$PWD/relay-config:/config:ro" \
  cam-relay --bind 0.0.0.0 --allow-non-loopback \
    --route-rules /config/route-rules.json \
    --relay-settings /config/relay-settings.json
```

The container image is not published yet; see
[`docs/RELEASE.md`](docs/RELEASE.md).

## Documentation

| Document                                           | What it covers                                        |
| -------------------------------------------------- | ----------------------------------------------------- |
| [`docs/SPEC.md`](docs/SPEC.md)                     | Numbered functional and non-functional requirements   |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)     | Layering, adapter contract, relay and router design   |
| [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) | Threat model and controls for handling credentials    |
| [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md)       | Environment setup, commands, adding an adapter        |
| [`docs/TESTING.md`](docs/TESTING.md)               | Test strategy, including testing without real secrets |
| [`docs/ROADMAP.md`](docs/ROADMAP.md)               | Milestones M0 through v1.0                            |
| [`docs/research/`](docs/research/)                 | Per-provider evidence notes with confidence markers   |
| [`docs/adr/`](docs/adr/)                           | Architecture decision records                         |

## Security

This application handles credentials. Its controls include no telemetry,
keeping secrets out of logs, binding the relay to loopback unless it is
explicitly configured otherwise with an auth token, and using a recoverable
backup for every managed-tool configuration replacement. The reasoning is in
[`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

## Relationship to other projects

MARS Desktop applies a provider-adapter design across multiple AI agents.
Historical notices and provenance details are retained in [`NOTICE`](NOTICE)
and [`docs/OAUTH_PROVENANCE.md`](docs/OAUTH_PROVENANCE.md).

**This project is not affiliated with, endorsed by, or sponsored by Anthropic,
OpenAI, Anysphere, xAI, Google, or any other vendor whose tools it manages.**
All product names are trademarks of their respective owners. Using this tool to
manage your own accounts is your responsibility under each vendor's terms of
service.

## License

[GPL-3.0-or-later](LICENSE) © Meta-Develop
