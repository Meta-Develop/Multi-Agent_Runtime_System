# Packaging and global install

MARS CLI is the command-line application, invoked as `mars`. The supported
invocation surface is a machine-global `mars` on `PATH`, not a per-repository `cargo run` wrapper
around a pinned checkout.

The CLI is built from `crates/mars/src/bin/mars.rs`.

## Nix

The repository flake exports the `mars` and `default` package and app
attributes for each supported system. It builds the release `mars` binary
with the Rust toolchain selected by `rust-toolchain.toml`.

On Linux the same locked root-workspace build also includes the existing
`coding-agent-manager` binaries `account-authority`, `cam-grok-setup`, and
`cam-codex-setup`. The output contains all four binaries under `bin/`, with
`source-manifest.json` beside that directory. It also installs identical
manifest bytes at `share/mars/source-manifest.json`, the protected
declaration at `share/mars/mars-helper.json`, and setup declarations at
`share/mars/grok-setup-helper.json` and `share/mars/codex-setup-helper.json`.
Darwin ships the `mars` binary without the Linux helpers and manifests.

Continuous package build and installed-binary checks cover `x86_64-linux`.
The `x86_64-darwin` and `aarch64-darwin` outputs are evaluation-only in CI;
their package builds, installation and runtime behavior remain unqualified.
The exported `aarch64-linux` output is also unqualified by package CI.

The deterministic manifest records `schema_version: 1`, `source_revision`,
`source_state`, and sorted relative source entries. Regular files carry their
SHA-256, size, and executable bit; symbolic links carry a SHA-256 of their link
target bytes and are not followed. It binds the immutable package fileset,
including both crates, the root lockfile, flake definition/lockfile, and Rust
toolchain file. It excludes the desktop source and private runtime data; it is
not a manifest of the entire repository. It contains no build timestamps or
machine-local source paths. Dirty and unknown inputs remain dirty and unknown.

The Linux build exports `MARS_SOURCE_MANIFEST_SHA256` from those generated
manifest bytes before Cargo compilation. This is a build-phase input read,
with no import-from-derivation. After stripping and other binary fixups, the
package writes `share/mars/mars-helper.json` with exactly four fields:

```json
{
  "schema": "mars-source-bound-mars-helper-v1",
  "binary_sha256": "<SHA-256 of final bin/mars>",
  "source_manifest_sha256": "<SHA-256 of installed manifest bytes>",
  "main_entry_sha256": "<SHA-256 of immutable crates/mars/src/bin/mars.rs>"
}
```

The setup declaration has schema `mars-source-bound-grok-setup-helper-v1`
and exactly `binary_sha256`, `source_manifest_sha256`, and `setup_entry_sha256`
in addition to `schema`. It binds the final setup ELF, the same source manifest,
and immutable `crates/account-manager/src/bin/grok_setup.rs`. Packaging checks
its metadata-only `--help` route without preparing an account or starting
vendor login. At runtime, `complete` and `refresh-models` on `cam-codex-setup`
and `cam-grok-setup` run one catalog-only vendor command and report the
count of models with a non-empty known effort menu in text and JSON. The
command holds that account's use lease until the vendor exits. A failed refresh leaves the account
complete and prints the `refresh-models` command. The install check does not
run those commands.

The main and setup binaries are regular native ELFs. Both manifest copies and
the declarations are regular, bounded files installed with mode
0444. The Linux install check verifies these hashes, exact declaration fields,
ELF header, CLI version/revision/state, helper `--help`, and identical manifest
copies. Store finalization supplies root ownership after the build user exits;
installCheck does not claim to have passed protected root-owned runtime capture
inside the build sandbox. It performs no login or listener startup and does
not establish runtime containment.

Linux additionally exports `packages.<system>.runtime-test-helpers`. Its five
links resolve to genuine locked Nix store executables: coreutils `env`, `sleep`
and `stat`, Bash `sh`, and util-linux `findmnt`. This output supplies existing
runtime test prerequisites without replacing the main binary or changing the
default package/app. Darwin receives neither this output nor the Linux main
declaration and compile binding.

### Source-bound Linux CI

Rust CI calls the reusable Nix package workflow once. The producer evaluates
the Linux and Darwin package derivations and builds only the Linux package and
helper output. Evaluation and build use both `--no-update-lock-file` and
`--no-write-lock-file`, sandboxing, one build job and one core. The lockfile hash
must remain unchanged. Only checksum-verified official Nix 2.35.2 is installed,
and only on ephemeral GitHub-hosted Linux runners; the shared installer passes
an allowlisted environment without credential exports to curl and the official
installer. The package workflow also supports manual diagnostics but has no
separate automatic PR/push build.

Before building, the producer runs
`python3 -I -B .github/scripts/test_nix_package_fileset.py`. This standard-library
fixture copies Git-listed source files into a temporary directory and first
requires locked `x86_64-linux` package evaluation to succeed. It then removes
`crates/mars/build.rs` from that copy and requires evaluation to reject the missing fileset
input explicitly. Missing Nix, prerequisite failures and unrelated evaluation
errors fail the fixture. The checkout is never modified, and both evaluations
must preserve the copied lockfile bytes. This check shares the producer's
required Rust CI aggregate and existing CI failure intake.

The producer exports the complete public runtime closure with standard
`nix-store --export` and uploads only that payload and its public JSON receipt.
Independent producer outputs bind the artifact ID, receipt/payload hashes,
selected checkout revision, lockfile, exact store roots, installed manifest,
final main ELF and entry source. The producer also validates the setup
declaration and exposes the final setup ELF hash as `grok_setup_sha256`.
The existing closure receipt schema and consumer checks are preserved; the
payload covers the setup binary and its declaration in the same package root.
The Linux library shards and integration jobs
download that exact artifact in the same run. They verify hashes before parsing
the receipt or importing into a real Nix store, retain normal signature/trust
policy, and check protected ancestry, final bytes and checkout source entries.
No consumer rebuilds the Nix source package.

Before its first Cargo compilation, each consumer sets the same
`MARS_SOURCE_MANIFEST_SHA256` and the existing
`MARS_CURSOR_MAIN_HELPER_FOR_TEST`, `MARS_CURSOR_MAIN_HELPER_SHA256_FOR_TEST`
and `MARS_CURSOR_MAIN_HELPER_SOURCE_SHA256_FOR_TEST` qualification inputs from
that verified package. The genuine helper output precedes other PATH entries.
Package and controller use the exact PR head (or push SHA), not different
synthetic-merge and head sources. Existing delegated user-manager, namespace,
cgroup and test partition gates still run; missing producer/import/binding
fails the required aggregate rather than skipping tests. No credentials,
private homes, mutable caches or deployment records enter the artifact.

This CI package is a candidate for that source revision. It does not establish
accepted default-branch installation, fresh-shell invocation, persistent CAM
authority or provider/runtime acceptance. The deployment gates below still
apply.

From a checkout of this repository:

```bash
nix profile install .#mars
mars --version
```

From GitHub, after the revision you want is on the default branch or another
ref:

```bash
nix profile install github:Meta-Develop/Multi-Agent_Runtime_System#mars
```

One-shot execution without a profile install:

```bash
nix run . -- --version
```

A NixOS or Home Manager configuration can take the same package from this
flake's `packages` output or from the `overlays.default` attribute, which
exposes `mars`.

Updating the installed binary is a machine-level operation: upgrade the
profile, or bump the flake input that points at this repository and rebuild
the host or Home Manager generation. That single update applies to every
working directory. Repositories no longer carry their own orchestrator pin
for launch.

The flake still exports the development shell used for CI-parity Cargo
gates. That shell is not the install path.

## Non-Nix hosts

From a checkout, install the `mars` binary
into Cargo's binary directory:

```bash
cargo install --locked --path crates/mars --bin mars
mars --version
```

Re-run that command to update. A crates.io publication is not part of this
slice; a future published crate would use the same global-binary contract.

## Linux CAM authority endpoint

The standard Linux client endpoint is `mars/account-authority.sock` beneath
`XDG_RUNTIME_DIR` when that directory is absolute, non-symlink, owned by the
effective user, and has no group/world permissions. Otherwise the client uses
`/run/user/<effective-uid>/mars/account-authority.sock`. The connection still
checks socket ancestry and the authority enforces same-UID peers. Explicit
`--cam-authority-socket` and `MARS_CAM_AUTHORITY_SOCKET` overrides are preserved.
This default does not enable authority transport on Windows.

The headless authority needs its own long-lived process under the same Linux
user as MARS. For a systemd user installation, the minimal service settings are:

```ini
[Service]
ExecStart=<accepted-package>/bin/account-authority --socket-path %t/mars/account-authority.sock
RuntimeDirectory=mars
RuntimeDirectoryMode=0700
UMask=0077
Restart=on-failure

[Install]
WantedBy=default.target
```

Replace `<accepted-package>` with the absolute immutable package path containing
the accepted `mars` and `account-authority` binaries and their source binding.
The user's normal `XDG_RUNTIME_DIR` must match the user manager's `%t` directory.
Keep the service stopped until that package is accepted; inspect any existing
authority before starting it, because the server replaces an existing socket.
Enable the unit for normal user-manager sessions. Persistence beyond the last
login depends on the host's approved user-manager lifetime; do not enable
lingering or start a manager as an installation workaround.

Run the service as the operator user, never as root. Retain the existing CAM
data directory: `$XDG_DATA_HOME/coding-agent-manager`, or
`$HOME/.local/share/coding-agent-manager` when `XDG_DATA_HOME` is unset.
The service and MARS must share that data-directory identity. Installing the
service does not complete owner OAuth or select a pending account.

The package output supplies the Linux binaries and source manifest, not their
host deployment. The Windows GUI additionally requires its existing private
`authority-connection.json` record and the fixed root-protected WSL launcher
`/usr/local/libexec/mars-account-authority` resolving to the accepted package's
`bin/account-authority`. That record binds the distribution, non-root user/UID,
socket, helper path and ELF SHA-256, source-manifest SHA-256, and authority ID.
Use hashes of the final installed helper and manifest, not intermediate build
artifacts. The relay verifies those bindings and protected package ancestry;
a user-writable Cargo install alone does not meet that deployment contract.

Installing that launcher, connection record, and same-user persistent service
is a separate reviewed deployment step. This flake does not write them, enable
lingering, change user-manager lifetime, install the Windows GUI, or select an
account. Package checks do not establish accepted-default-branch status,
fresh-shell invocation, GUI-to-WSL principal continuity, owner login, or actual
delegated Linux runtime containment; each still needs its own acceptance proof.

## Version recording

`mars --version` and `mars -V` print this text, plus a trailing newline:

```
mars {package_version}
package_version={package_version}
source_revision={40-lowercase-hex-or-empty}
source_state={clean|dirty|unknown}
```

`package_version` is the crate version defined in `crates/mars/Cargo.toml` and governed by
the SemVer criteria in [docs/VERSIONING.md](VERSIONING.md). `source_revision`
is empty, or 40 lowercase hexadecimal digits. `source_state` is `clean`,
`dirty`, or `unknown`. Bump `package_version` (and its synchronized files listed
in [docs/VERSIONING.md](VERSIONING.md)) whenever a release milestone changes
user-visible behavior; `source_revision` tracks individual builds within that
version.

A Cargo install from a git checkout records that identity at compile time by
probing git in `CARGO_MANIFEST_DIR`.

The Nix package fileset does not include `.git`, so that probe cannot see the
flake checkout. It does include `crates/mars/build.rs`, which applies the packager
environment before the values are compiled in. The derivation passes
`MARS_SOURCE_REVISION` and `MARS_SOURCE_STATE`. When `self.rev` is a non-null
string, the state is `clean` and the revision is `self.rev`. Otherwise, when
`self.dirtyRev` is a non-null string, the state is `dirty` and the revision is
the 40-digit commit inside `self.dirtyRev`, without Nix's `-dirty` suffix.
Otherwise the state is `unknown` and the revision is empty. The install check
requires both binaries' `--version` output to contain the package version and
the exact `source_revision` and `source_state` lines from those inputs.

Source archives and `cargo package` have no git metadata. Set
`MARS_SOURCE_REVISION` and `MARS_SOURCE_STATE` together for those builds. If
that pair is absent, the identity is unknown.

`unknown` and `dirty` are explicit. A revision is recorded only for `clean` or
`dirty` when it is 40 hexadecimal digits. A dirty value may also arrive as
that commit plus a `-dirty` suffix; the suffix is removed and the state stays
`dirty`. Any other combination is `unknown` with an empty revision.

The build script asks Cargo to rerun it when the package inputs (`src`, tests,
benches, schemas, docs, scripts, the manifest, the lockfile, the
flake, and this build script) change, and when the git HEAD, index, or current
branch ref changes. Git resolves those paths, including when `.git` is a
linked-worktree gitfile. An incremental rebuild therefore re-probes a dirty
worktree instead of reusing a clean stamp from the previous build script run.

The running binary does not read the repository it orchestrates. The printed
identity is the one recorded at compile time.

Enforcement of a repository minimum or required orchestrator version stays
deferred and is not part of this identity surface.

### Unsigned CLI release staging

Run [MARS CLI Unsigned Release Staging](../.github/workflows/mars-cli-release.yml)
manually with `workflow_dispatch`. The optional `release_tag` must match `v`
followed by the package version in `crates/mars/Cargo.toml`. Each run checks the binary's
version and clean source revision against the selected commit, then uploads
unsigned archives for Linux x86_64 and macOS arm64 (`.tar.gz`) and Windows
x86_64 (`.zip`). Each artifact includes a verified `SHA256SUMS` beside the
archive. The archive contains the CLI, license, README, and
`staging-receipt.json`. The workflow does not publish a release.

## MARS Suite installers (MARS Desktop + bundled `mars`)

The MARS Suite is the MARS Desktop app (`apps/desktop/`) built with the
`apps/desktop/src-tauri/tauri.suite.conf.json` overlay, which bundles the
`mars` CLI as a Tauri sidecar. Installing the app therefore installs `mars`.
The suite version is the `crates/mars/Cargo.toml` package version, and release tags
are bare `vX.Y.Z` tags.

[`scripts/package-mars-suite.py`](../scripts/package-mars-suite.py) is the
stdlib-only, fail-closed entry point (Python 3.9+, macOS, Linux and Windows):

- `stage-cli --target <triple> (--build | --mars-bin <path>) [--skip-version-exec]`
  builds `cargo build --locked --release --bin mars --target <triple>` or takes
  a prebuilt binary. It requires `mars --version` to print `mars <version>` (and
  a matching `package_version=` line) for the `crates/mars/Cargo.toml` version, then
  atomically copies it to `apps/desktop/src-tauri/binaries/mars-<triple>`
  (`.exe` on Windows, mode `0755` on POSIX). It refuses symlinked sources,
  destinations and `binaries/` directories. `--skip-version-exec` is only for
  cross-architecture targets the host cannot run, such as
  `x86_64-apple-darwin` on an Apple Silicon runner.
- `build --target <triple> --bundles <app,dmg,nsis,deb,rpm> [--mars-bin <path>] [--no-sign] [--skip-cli-build] [--skip-version-exec]`
  stages the sidecar, runs `npx tauri build --ci --config src-tauri/tauri.suite.conf.json --features desktop --target <triple> --bundles <list> -- --locked`
  from `apps/desktop/` (after `npm ci`), checks that each requested bundle
  exists, and prints a JSON summary.
- `install-macos [--target <triple>] [--applications-dir /Applications] [--bin-dir ~/.local/bin] [--mars-bin <path>] [--skip-build] [--remove-legacy-workbench] [--replace-existing-cli]`
  builds the `.app` for the host architecture, verifies
  `MARS Desktop.app/Contents/MacOS/mars` and its `--version`, installs the app
  by copying to a sibling staging directory and swapping it in (restoring the
  previous app if any later check fails), atomically points
  `<bin-dir>/mars` at the bundled CLI, and verifies `<bin-dir>/mars --version`.
  An existing standalone regular file at `<bin-dir>/mars` (for example a prior
  `cargo install` binary) is never overwritten unless `--replace-existing-cli`
  is passed; with it the file is atomically replaced by the symlink. If the
  post-install `mars --version` check fails, the previous app, and the previous
  file or symlink target at `<bin-dir>/mars`, are restored.
  It never overwrites a non-symlink `<bin-dir>/mars` without that flag (and never
  a directory), and removes
  `MARS Workbench.app` only with `--remove-legacy-workbench`.
- `print-version` prints the `crates/mars` package version.

[`mars-suite-release.yml`](../.github/workflows/mars-suite-release.yml) runs on
`vX.Y.Z` tag pushes and `workflow_dispatch` (`release_tag`,
`publish_draft_release`). It is read-only (`contents: read`) except for the
final `publish-draft-release` job (`contents: write`). A preflight checks
portability, `verify_workbench_release.py check-all`, tag/`crates/mars/Cargo.toml` parity
and the suite unit tests, then builds in parallel:

| Platform | Runner / target                             | Installer                                                    |
| -------- | ------------------------------------------- | ------------------------------------------------------------ |
| macOS    | `macos-latest`, `aarch64-apple-darwin`      | `mars-suite-<version>-aarch64-apple-darwin.dmg`              |
| macOS    | `macos-latest`, `x86_64-apple-darwin`       | `mars-suite-<version>-x86_64-apple-darwin.dmg`               |
| Windows  | `windows-latest`, `x86_64-pc-windows-msvc`  | `mars-suite-<version>-x86_64-pc-windows-msvc-setup.exe`      |
| Linux    | `ubuntu-latest`, `x86_64-unknown-linux-gnu` | `mars-suite-<version>-x86_64-unknown-linux-gnu.deb` / `.rpm` |

Each job writes a per-platform `SHA256SUMS.txt`. The Linux job also checks that
both packages contain `/usr/bin/mars`. The publish job verifies every
per-platform manifest, flattens the installers (failing on any name collision),
writes an aggregate `SHA256SUMS.txt`, uploads it as `mars-suite-release-assets`,
and creates or updates a **draft** GitHub Release. It refuses to touch a release
that is already published; a human publishes the draft after review.

Where `mars` lands after install:

- macOS: `MARS Desktop.app/Contents/MacOS/mars`. It is not on `PATH` by
  default; run `install-macos` (links `~/.local/bin/mars`) or link it manually.
- Linux: the deb and rpm install `/usr/bin/mars`, already on `PATH`.
- Windows: the per-user NSIS installer puts `mars.exe` beside the MARS Desktop
  executable and adds that directory to the current user's `PATH`
  (`windows/nsis-hooks.nsh`; the uninstaller removes it). Open a new terminal
  to pick it up.

Signing is optional. Without secrets, every installer is unsigned: macOS
Gatekeeper requires `xattr -cr "/Applications/MARS Desktop.app"` after copying
the app, and Windows SmartScreen requires **More info**, **Run anyway**. Setting
the `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`,
`APPLE_ID`, `APPLE_PASSWORD` and `APPLE_TEAM_ID` repository secrets makes the
macOS jobs sign and notarize. The Windows job is always built with `--no-sign`:
Tauri v2 does not read a bare certificate-thumbprint variable, so Windows
signing needs a certificate-import step plus Tauri signing config, which is
follow-up work. The draft-release job also fails closed if tag `vX.Y.Z` already
exists on the remote at a commit other than `GITHUB_SHA`. Unsigned open-source builds are
acceptable as long as the checksums are published beside them. The staging
workflows `mars-cli-release.yml` and `account-manager-release.yml` are
separate, manual-only and unsigned.

## macOS embedded Linux VM distribution (Phase 5v-a contracts)

**P0 status.** Lima is the macOS P0 prerequisite. Desktop onboarding
will install Lima alongside provider CLIs and automatically provision a
MARS-managed Linux VM. A host credential and proxy relay will keep long-lived
credentials on the host. The embedded `Virtualization.framework` contracts
below are deferred optional work outside P0 delivery and release gates.

The embedded macOS containment architecture runs one headless,
native-architecture Linux micro-VM per admitted invocation via Apple
`Virtualization.framework` (`aarch64` first; `x86_64` separately qualified).
Phase 5v-a establishes the build, provenance, signing, and offline preflight
contracts while keeping native Darwin execution refused (`MacOsHasNoReviewedProfile`):

- **Linux guest image derivation (`packaging/darwin-vm/image.nix`):** On Linux
  systems (`aarch64-linux` and `x86_64-linux`), `flake.nix` exposes a
  separately evaluable `packages.<system>.darwin-vm-image` attribute. It uses
  the existing Linux `mars` closure, pinned `flake.lock`, and a separate
  image-specific fileset (`packaging/`, lockfiles) so the default
  `mars` package fileset, installed outputs, and Darwin evaluation remain
  independent of VM image and Xcode tooling. The derivation rejects dirty or
  unknown source identities, requires the real `kernel.configfile` with
  unified cgroup v2, namespaces, virtio, and ext4 enabled, packages a
  statically linked initrd BusyBox with complete `kmod` closure and fail-closed
  module loading, builds an immutable ext4 `rootfs.ext4` strictly below
  **5 GiB** with `mars`, `systemd`, delegated user-manager drop-in, D-Bus, Git,
  ripgrep, and `bubblewrap`, and emits a clean-source `image-receipt.json` with
  license provenance.
- **Dedicated Swift helper (`packaging/darwin-vm/Helper.swift`):** Built
  outside Cargo via `scripts/darwin-vm/build-darwin-vm-helper.sh` with a **macOS 12.0**
  deployment floor (`VZGenericPlatformConfiguration` and destructive VM stop)
  and `packaging/darwin-vm/Virtualization.entitlements`
  (`com.apple.security.virtualization=true` only; `com.apple.vm.networking` is
  excluded because Apple NAT is exempt). The helper build enforces clean-source
  provenance, descriptor-bound ancestor checks, private `0700` staging,
  exclusive atomic directory publication (`renameatx_np` with `RENAME_EXCL`),
  and post-publication digest verification of both binary and receipt, binding
  `Helper.swift` and entitlements digests into `helper-build-receipt.json`.
  Local qualification uses `--signing-mode adhoc`
  (`QualificationHelperIdentity`); production requires
  `--signing-mode developer-id` with Hardened Runtime, secure timestamps,
  notarization, and stapling (`ProductionHelperIdentity`).
- **Release assembly and protected install root:**
  `scripts/darwin-vm/assemble-darwin-vm-release.sh` verifies a clean Git checkout and
  requires Ed25519-authenticated native-builder receipt envelopes
  (`--builder-trust-roots` with distinct keys per builder role) for host `mars`
  (`--host-receipt`), the Swift helper (`--helper-receipt`), and the Linux
  guest image (`--image-receipt` / `image-receipt.signed.json`), checking exact
  revision, package version, architecture, `flake.lock`/`Cargo.lock`,
  `Helper.swift`/`Virtualization.entitlements` checkout digests, authenticated
  `rust_version`, and `< 5 GiB` rootfs bounds. It copies from descriptor-bound
  `openat(O_NOFOLLOW)` inputs into a private `0700` staging directory, emits
  canonical UTF-8 JSON matching Rust byte-for-byte, publishes the generation
  directory exclusively and atomically (`renameatx_np`/`renameat2`), and
  re-verifies every published artifact digest for the protected macOS install
  root:

  ```text
  /Library/Application Support/MARS/VM/generations/<manifest-sha256>/
  ```

  Live installation switches the generation selector atomically after fsyncing
  staged files on the same filesystem while quiescent; production admission
  remains denied by default until an offline-signed detached production policy
  is installed after Phase 5v-e physical signed qualification.
