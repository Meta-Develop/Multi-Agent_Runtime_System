# Versioning Policy

Multi-Agent Runtime System (MARS) uses [Semantic Versioning 2.0.0](https://semver.org/) (`MAJOR.MINOR.PATCH`) for the root `multi-agent-runtime-system` package (`mars` CLI) and pairs it with compile-time Git provenance.

## Version Numbers vs. Build Provenance

`mars --version` prints both the semantic package version and exact source provenance:

```text
mars {package_version}
package_version={package_version}
source_revision={40-lowercase-hex-or-empty}
source_state={clean|dirty|unknown}
```

- **`package_version`** communicates user-visible capability milestones and compatibility boundaries. Operators, release notes, and packaging checks rely on it to know what changed between builds.
- **`source_revision`** and **`source_state`** identify the exact Git commit and working-tree cleanliness of an individual build within a release line.

A changing `source_revision` does not replace bumping `package_version`. Whenever user-visible behavior, CLI surfaces, runtime support, or selection semantics change, bump `package_version` according to the criteria below.

## Bump Criteria

### Pre-`1.0` (`0.x.y`, current release line)

While MARS is on the `0.x` series:

- **Bump MINOR (`0.X.0`, reset `PATCH` to `0`)** for:
  - New user-visible CLI commands, subcommands, flags, or machine-readable output surfaces.
  - Substantial behavior changes in model selection, scoring, quota accounting, supervision, worktree isolation, account authority integration, or execution containment.
  - Adding, enabling, or removing supported runtimes or automatic runtime discovery behavior.
  - Breaking changes to CLI flags, environment variables, configuration files, state layouts, or report schemas (document migration steps in [RELEASE_NOTES.md](../RELEASE_NOTES.md)).
- **Bump PATCH (`0.x.Y`)** for:
  - Backwards-compatible bug fixes, crash fixes, and edge-case hardening.
  - Security fixes and dependency updates that do not alter public contracts.
  - Model prior, benchmark, capability, or API pricing data refreshes without changing scoring mechanics.
  - Packaging, build-script, or install-check fixes with no CLI or behavioral change.
- **No version bump** for:
  - Documentation-only edits, comment clarifications, or test-only additions.
  - CI workflow adjustments or internal refactors that do not change user-visible behavior, outputs, or runtime contracts.

### Post-`1.0` (`X.Y.Z`)

Once MARS reaches `1.0.0`, strict Semantic Versioning applies:

- **MAJOR (`X.0.0`)**: Breaking changes to CLI commands/flags, configuration formats, environment variables, state layouts, or versioned schemas.
- **MINOR (`X.Y.0`)**: Backwards-compatible new features, commands, runtimes, or capabilities.
- **PATCH (`X.Y.Z`)**: Backwards-compatible bug fixes, security fixes, and prior/data updates.

### Pre-Release Identifiers

Optional pre-release suffixes (`-alpha.N`, `-beta.N`, `-rc.N`) may be used when staging a release candidate before cutting the final `MAJOR.MINOR.PATCH` release. Never reuse a pre-release identifier for a different commit.

## Synchronized Files

`Cargo.toml` (`[package].version`) is the single source of truth for the `mars` crate version. `src/build_identity.rs` (`CARGO_PKG_VERSION`) and `flake.nix` read it automatically.

When bumping `multi-agent-runtime-system`, update all of the following files in the same change:

1. `Cargo.toml` — `[package].version`
2. `Cargo.lock` — `[[package]]` entry for `multi-agent-runtime-system`
3. `deny.toml` — license exception `multi-agent-runtime-system@<version>`
4. `packaging/darwin-vm/Helper.swift` — `helperVersion`
5. `RELEASE_NOTES.md` — promote `## Unreleased` items into `## <version>` (or add the `## <version>` section)

`scripts/tests/test_version_consistency.py` enforces this synchronization as part of the standard Python test suite (`python3 -B -m unittest discover -s scripts/tests -p 'test_*.py'`).

## Independent Components and Schemas

- **Account Manager / MARS Workbench (`account-manager/`):** `coding-agent-manager` (`account-manager/core`) and the desktop application (`account-manager/src-tauri`, `account-manager/package.json`) maintain their own version stream independently of `multi-agent-runtime-system`. When bumping `coding-agent-manager`, update its manifests, lockfiles, `account-manager/src-tauri/deny.toml`, `account-manager/src-tauri/tauri.conf.json`, `account-manager/package.json`, `account-manager/package-lock.json`, and `account-manager/nix/package.nix` together.
- **JSON Schemas (`schemas/`):** Structured report and plan schemas carry explicit `schema_version` integers and evolve only when their wire contract changes, not on every crate bump.

## When and How to Bump

1. **During work on a branch:** Record user-visible changes under `## Unreleased` in `RELEASE_NOTES.md` if the branch does not cut a new version immediately.
2. **Before integrating a release milestone to `main` or rebuilding/installing a new local binary:**
   - Choose MINOR vs. PATCH using the criteria above.
   - Update all five synchronized files in one coherent commit.
   - Verify with the pinned Nix toolchain:
     ```bash
     nix develop . -c python3 -B -m unittest discover -s scripts/tests -p 'test_*.py'
     nix develop . -c python3 -B scripts/ci/check_repository_portability.py
     nix develop . -c cargo fmt --all -- --check
     nix develop . -c cargo check --locked --all-targets
     nix develop . -c cargo deny --locked check -D warnings advisories bans licenses sources
     nix develop . -c cargo test --locked --all-targets
     ```
3. **Tagging and installation:**
   - For formal releases on `main`, create an annotated Git tag matching `vX.Y.Z` (for example, `v0.4.0`).
   - Rebuild (`nix profile install .#mars` or `cargo build --locked --release --bin mars`) and confirm `mars --version` reports the new `package_version`, the integrated `source_revision`, and `source_state=clean`.
