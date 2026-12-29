# Required checks for `main`

The `main-required-ci` ruleset requires these stable pull-request check names:

- `Required Rust CI gate`
- `Required account manager CI gate`
- `Cargo.lock, RustSec, licenses, bans, and sources`
- `Cargo.toml rust-version`

## Tier 1 · Pull requests

All four workflows start on every pull request. Repository portability and
Scope UI tests run for every change. For a fast-tier PR, the Rust job checks
formatting, all locked targets, and Clippy with warnings denied when Rust,
Cargo, toolchain, or Rust CI inputs changed. For other changes, the job logs
the decision and succeeds without installing the toolchain or restoring a cache.
Both the fast Rust checks and the MSRV build treat `README.md`, `docs/`,
`.github/SECURITY.md`, and other repository files used by Rust targets as inputs.
Changes limited to `.github/REQUIRED_CHECKS.md` or Scope UI source skip both.

Account Manager runs frontend and release checks on Ubuntu for desktop app,
Account Manager, Workbench script, and release metadata changes. In fast mode,
changes to the desktop shell, Account Manager crates, Workbench scripts, or
Rust and lockfile inputs select the desktop lockfile check and both Rust modes
on Ubuntu. The same Rust checks run for shared desktop fixtures that Rust
embeds. Other frontend source edits under `apps/desktop/src/` run only the
Account Manager frontend job. The supply-chain audit and MSRV build each run
when their own inputs change.

All four workflows use [the shared path classifier](scripts/ci_change_scope.py).
It compares the PR merge checkout with its first parent and verifies that both
parents match the PR event. Checkout fetches two commits of depth. An empty diff,
missing or mismatched metadata, or any Git error selects the full checks. The two
aggregate gates use `if: always()` and require successful classification and
`success` for every selected dependency. A missing mode, failed, cancelled, or
unexpectedly skipped required job fails its gate. The audit and MSRV jobs keep
their required check contexts and omit heavy steps only on an explicit `false`
classification.

## Tier 2 · Full validation

Pushes to `main` and tags and manual dispatches run full validation. On `main`,
the Account Manager, supply-chain, and MSRV workflows ignore pushes that only
change `maco-coordination.json`. The existing weekly supply-chain schedule runs
the full audit. Add `ci:full` to a PR to run all four workflows in full on that
PR. Full Account Manager validation runs the frontend and desktop lockfile
checks and both Rust modes on Ubuntu, macOS, and Windows. Adding or removing
the label triggers a new classification.

Changes to the Nix flake, Nix packaging workflow and helpers, or Linux shard
definitions and wrappers also select full Rust CI. In full mode, the Rust gate
requires the Nix package, portability, all 15 Linux library and both integration
shards via the Linux aggregate, the macOS/Windows matrix, and Scope UI. Edits to
`ci.yml` alone exercise fast mode on the PR. Use `ci:full` to validate heavy job
changes before merge. The `main` push runs the full matrix.

Keep the gate job names stable when changing workflow internals, or update the
ruleset and this file in the same reviewed change. Require current-head checks.
Before enabling enforcement, verify on a small test PR that auto-merge waits
while a required gate is queued or running. Deliberately fail a gate to verify
that it blocks the merge, then restore the passing test and verify it can merge.

For an emergency, only the repository owner should change the ruleset or use a
configured owner-only pull-request bypass. Record the reason and affected PR in
the issue or PR before bypass, then restore enforcement and verify the GitHub
ruleset audit entry. Routine automation must not use a bypass.
