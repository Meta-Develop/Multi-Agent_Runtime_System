# MARS Desktop release process

## Versioning

Semantic versioning. Until v1.0, minor versions may break compatibility, and the
changelog says so explicitly when they do.

These synchronized files carry the MARS Desktop / `coding-agent-manager`
version and must agree:

- `account-manager/package.json`
- `account-manager/package-lock.json` (top-level and `packages[""]`)
- `account-manager/core/Cargo.toml`
- `account-manager/src-tauri/Cargo.toml` (package and core path dependency)
- `account-manager/src-tauri/tauri.conf.json`
- `account-manager/src-tauri/deny.toml` (`coding-agent-manager` and
  `coding-agent-manager-desktop` license exceptions)
- `account-manager/nix/package.nix`
- `Cargo.lock` and `account-manager/src-tauri/Cargo.lock`

Run the fail-closed verifier locally (and in CI) to check version parity,
Dockerfile packaging/security invariants, and workflow SHA-pinning guards:

```sh
python3 -I -B scripts/ci/verify_workbench_release.py check-all
```

Before cutting a release tag (`workbench-vX.Y.Z`; bare `vX.Y.Z` tags are
reserved for root MARS releases per `docs/VERSIONING.md`), also verify tag
parity and the dated `CHANGELOG.md` entry:

```sh
python3 -I -B scripts/ci/verify_workbench_release.py check-versions \
  --tag workbench-v0.2.0 --require-changelog
```

To generate and strictly verify deterministic `SHA256SUMS.txt` manifests for a
staged artifact directory (refusing symlinks, path traversal, duplicates, and
unmanifested extra files):

```sh
python3 -I -B scripts/ci/verify_workbench_release.py generate-checksums --dir <stage-dir>
python3 -I -B scripts/ci/verify_workbench_release.py verify-checksums --dir <stage-dir>
```

## Current CI previews and unsigned staging workflow

The `macos-dmg-preview` job in `.github/workflows/account-manager.yml` builds
unsigned preview `.dmg` files for `aarch64-apple-darwin` and
`x86_64-apple-darwin` on `macos-latest`. It runs on the workflow's pull requests,
pushes to `main` and tags, and manual dispatches. The existing push ignore for
`maco-coordination.json` still applies. Each workflow artifact is named
`mars-workbench-macos-<arch>-<commit>` and contains the disk image,
`SHA256SUMS.txt`, and a commit/status receipt, with 7-day retention. CI requires
exactly one image per target, runs `hdiutil verify` and `file`, and checks the
relative SHA-256 manifest with `shasum -a 256 -c SHA256SUMS.txt`.

`.github/workflows/account-manager-release.yml` adds a manual-only
(`workflow_dispatch`) unsigned staging workflow with least-privilege
`contents: read` permissions and SHA-pinned actions. It runs
`scripts/ci/verify_workbench_release.py check-all`, builds and smoke-tests the
`account-manager/Dockerfile` `cam-relay` container image (verifying non-root UID
`10001` and fail-closed non-loopback/auth-token startup refusal), stages
unsigned macOS `.dmg`, Linux `.deb`/`.rpm`, and portable Windows artifacts, and
generates/verifies per-platform and aggregate `SHA256SUMS.txt` manifests as
14-day workflow artifacts. It does not hold signing credentials, does not create
GitHub Releases, and does not push container images to a registry.

These previews and staged bundles are unsigned and not notarized. The jobs use
no Apple, Windows, GPG, or Tauri signing secrets. Adding the workflow does not
establish a successful CI run or real-Mac acceptance; installation, Keychain
behavior, and account-authority verification remain open.

## MARS Suite installers

MARS Desktop also ships inside the unified MARS Suite: the desktop app built
with `src-tauri/tauri.suite.conf.json`, which bundles the `mars` CLI as a
sidecar. Suite releases follow the root `Cargo.toml` version and `vX.Y.Z` tags,
not the `workbench-vX.Y.Z` tags above.

- `scripts/package-mars-suite.py` stages the version-checked CLI as
  `src-tauri/binaries/mars-<target-triple>` and runs `tauri build` for the
  suite (`stage-cli`, `build`, `install-macos`). See
  [`docs/PACKAGING.md`](../../docs/PACKAGING.md) for every option.
- `.github/workflows/mars-suite-release.yml` builds macOS (`aarch64` and
  `x86_64` `.dmg`), Windows (NSIS `-setup.exe`) and Linux (`.deb` and `.rpm`)
  installers, generates and verifies `SHA256SUMS.txt`, and opens a draft
  GitHub Release. Only its final job has `contents: write`.
- On macOS the CLI is `MARS Desktop.app/Contents/MacOS/mars`; on Linux the
  packages install `/usr/bin/mars`; on Windows `mars.exe` sits beside the app
  and the per-user installer adds that directory to the user `PATH` (open a
  new terminal). `install-macos` links `~/.local/bin/mars` to the bundled CLI (an existing
  standalone `mars` is only replaced with `--replace-existing-cli`). The
  in-app installer refuses to link a CLI that lives on a mounted DMG or in an
  App Translocation location; move `MARS Desktop.app` into `/Applications`
  first. The draft-release job fails closed when tag `vX.Y.Z` already exists on a
  commit other than the workflow's `GITHUB_SHA`.
- macOS disk images are signed and notarized only when the optional `APPLE_*`
  secrets are configured; the Windows installer is always built unsigned
  (`--no-sign`). Windows signing is follow-up work: it needs a certificate
  import step plus Tauri signing configuration, because Tauri v2 does not read a
  bare certificate-thumbprint variable. Unsigned
  builds need `xattr -cr "/Applications/MARS Desktop.app"` on macOS and the
  SmartScreen **Run anyway** prompt on Windows. For open-source distribution,
  unsigned installers with published checksums are acceptable; signing is an
  upgrade, not a requirement.

## Planned release steps

Signed release publication and automated draft GitHub Release creation remain
open. Preview and unsigned staging workflow artifacts do not satisfy these
release gates.

1. Confirm `main` is green on all three platforms.
2. Move `CHANGELOG.md`'s `Unreleased` section under the new version heading with
   today's date. Every user-visible change is listed; "various fixes" is not a
   changelog entry.
3. Bump the version in all synchronized files listed above in one commit (for
   example, `Bump MARS Desktop version to 0.2.0`).
4. After implementing and validating a signed release workflow, tag
   `workbench-v0.2.0` and push the tag. That workflow must build every platform,
   attach checksummed artifacts, and open a draft release. Current tag CI only
   provides checks and previews.
5. Review the draft: verify the artifact list is complete and the checksums are
   attached.
6. Publish.

## Planned release artifacts and open gates

| Platform  | Planned release artifacts and remaining gates                                                         |
| --------- | ----------------------------------------------------------------------------------------------------- |
| Windows   | Signed NSIS `.exe` installer; open (portable executable preview is separate)                          |
| macOS     | Signed and notarized `.dmg` for `aarch64` and `x86_64`; open (CI job produces unsigned previews only) |
| Linux     | `.deb`, `.rpm`, AppImage; open                                                                        |
| Container | Multi-architecture image running `cam-relay` headlessly; `Dockerfile` exists, publishing is open      |

### Headless relay container

`account-manager/Dockerfile` builds the `cam-relay` binary (`cargo build
--manifest-path account-manager/core/Cargo.toml --locked --release --bin
cam-relay`, with `build-essential`, `cmake`, `libdbus-1-dev`, and `pkg-config`
in the `rust:1.94.1-slim-bookworm` builder) into a non-root
`debian:bookworm-slim` image with `ca-certificates` and `libdbus-1-3`. It must
be built from the repository root, because the core crate uses the workspace
`Cargo.lock`:

```sh
docker build -f account-manager/Dockerfile -t cam-relay .
```

The image bakes in no credentials, tokens, rules, or settings; supply them at
run time. See the README for the variables. Because the container runs as non-root UID `10001` and desktop-saved
`route-rules.json` / `relay-settings.json` use Unix mode `0600`, copy only those
non-secret files into a dedicated read-only staging directory where UID `10001`
has search (`x`) permission on the directory and read permission on both files
(for example `chmod 0755` on the directory and `chmod 0644` on the staged
copies, `chown -R 10001` on the staging directory, or run with
`--user "$(id -u):$(id -g)"`) rather than bind-mounting the desktop data
directory directly. A listener that is reachable from outside the container needs `--bind 0.0.0.0 --allow-non-loopback` and a
non-empty `CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN`; otherwise the relay refuses
to start. Because `cam-relay` serves plain HTTP without built-in TLS, any
non-loopback or remote deployment must terminate TLS in front of the relay (for
example via a reverse proxy, ingress controller, or service mesh) and keep the
plain-HTTP backend on loopback (such as `-p 127.0.0.1:8787:8787`, which requires
Docker Engine 28.0.0 or later to rely on loopback publication for network
isolation because earlier versions can expose localhost-published ports to peers
on the same network segment; containers attached to the same Docker bridge can
still reach the plain-HTTP listener directly, so share that bridge only with
trusted peers) or a trusted private network interface so bearer tokens and
payloads are never sent unencrypted over an untrusted network (RFC 6750 §5.2).
The Dockerfile has not been built in CI, no image is published, and there is no
multi-architecture build. All three remain open release gates, as do signed and
notarized desktop installers and real-Mac acceptance.

Every release artifact must ship with a SHA-256 checksum. Release automation,
signing, notarization, and real-Mac Keychain/account-authority verification
remain open gates. Future signing keys belong in repository secrets and never
in the tree.

## Security releases

A fix for a credential-exposure issue ships as a patch release on its own, ahead
of any queued feature work, with the advisory published at the same time.

## Pre-1.0 caveat

Until v1.0, releases are for evaluation. The README states the current status,
and it is updated in the same commit as the version bump.
