# Verification before merging to `main`

Local verification is mandatory before merging. The `main-required-ci` ruleset
has been removed. No GitHub ruleset requires passing hosted checks on `main`.

Run the repository checks locally from the checkout root, along with the builds,
tests, and lint checks for the components you changed.

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_*.py'
python3 -B scripts/ci/check_repository_portability.py
```

## Optional hosted checks

Use **Actions → Run workflow** (`workflow_dispatch`) on the branch you want
to verify. Rust CI, Account Manager CI, MSRV, CI failure intake tests, and
supply-chain policy do not run on pushes or pull requests. The supply-chain
audit also runs weekly on Mondays at 03:17 UTC. All these runs are non-blocking.

The following job names identify results in Actions. “Required” in a job name
refers to the checks aggregated within that workflow.

- `Required Rust CI gate`
- `Required account manager CI gate`
- `Cargo.lock, RustSec, licenses, bans, and sources`
- `Cargo.toml rust-version`
- `Offline CI failure intake`
