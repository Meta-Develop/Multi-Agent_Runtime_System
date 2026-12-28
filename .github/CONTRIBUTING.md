# Contributing

## Development Setup

The authoritative local environment for CI parity is the repository's Nix
development shell:

```bash
nix develop .
```

It provides the Rust toolchain selected by `rust-toolchain.toml` and the Python
interpreter used by the repository-portability gate. An ambient system
toolchain is not evidence of CI parity.

## Verification

Run these one-shot gates before sending changes for review:

```bash
nix develop . -c rustc --version --verbose
nix develop . -c cargo --version --verbose
nix develop . -c cargo clippy --version
nix develop . -c python3 -m unittest discover -s scripts/tests -p 'test_*.py'
nix develop . -c python3 scripts/ci/check_repository_portability.py
nix develop . -c cargo fmt --all -- --check
nix develop . -c cargo check --locked --all-targets
nix develop . -c cargo clippy --locked --all-targets -- -D warnings
nix develop . -c cargo test --locked --all-targets
nix develop . -c cargo audit --deny warnings
nix develop . -c cargo deny --locked check -D warnings advisories bans licenses sources
```

These commands reproduce the Linux CI toolchain, the tracked-path portability
gate, and the supply-chain job. The development shell pins `cargo-audit` and
`cargo-deny` to the same releases CI installs.

They cannot compile or link target-specific code on actual macOS or Windows
runners. Validate platform-specific changes locally on native macOS, Linux, and
Windows hosts when those targets are affected; hosted GitHub Actions runs are
optional unless required by repository branch protection.

## Tests

Keep tests focused on the behavior changed by the patch. Prefer small unit
tests for pure logic and CLI/integration tests for user-visible command
behavior.

Production code must not use `unwrap()` or `expect()`. Return contextual errors
instead. Test code may use them when a failing setup step should fail the test
immediately.

Environment-gated or platform-gated tests must state the reason explicitly in
their `#[ignore = "..."]`, skip message, or assertion context.

## Versioning and Release Notes

MARS follows Semantic Versioning as documented in
[docs/VERSIONING.md](../docs/VERSIONING.md).

- Record user-visible changes under `## Unreleased` in
  [RELEASE_NOTES.md](../RELEASE_NOTES.md) on feature or fix branches.
- Before integrating a release milestone onto `main` or rebuilding an updated
  installed binary, bump `package_version` according to
  [docs/VERSIONING.md](../docs/VERSIONING.md) and update all synchronized files
  (`crates/mars/Cargo.toml`, `Cargo.lock`, `deny.toml`, `packaging/darwin-vm/Helper.swift`,
  and `RELEASE_NOTES.md`) in the same change.

## Commits

Write imperative, neutral, technical commit messages. Do not add tool,
automation, or authorship attribution to commit messages.
