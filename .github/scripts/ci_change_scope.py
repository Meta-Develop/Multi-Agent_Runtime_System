"""Decide which required CI checks can omit expensive work for a pull request."""

import json
import os
from pathlib import Path
import subprocess


SCOPE_FILES = {
    ".github/scripts/ci_change_scope.py",
    "scripts/tests/test_ci_change_scope.py",
}
FULL_RUST_FILES = {
    ".github/workflows/nix-package.yml",
    ".github/scripts/linux_ci_library_shards.py",
    ".github/scripts/linux_ci_cargo_test_partition.py",
    ".github/scripts/run-linux-ci-cargo-test-partition.sh",
    ".github/scripts/run-linux-all-tests-in-delegated-user-scope.sh",
    ".github/scripts/configure-github-hosted-root-libtest-userns.sh",
    ".github/scripts/configure-github-hosted-userns.sh",
    ".github/scripts/install-github-hosted-ci-nix.sh",
    ".github/scripts/prefetch_locked_github_inputs.py",
    ".github/scripts/test_nix_package_fileset.py",
    ".github/scripts/test_nix_package_fileset_checks.py",
    ".github/scripts/test_prefetch_locked_github_inputs.py",
}
DESKTOP_APP = "apps/desktop/"
DESKTOP_SHELL = DESKTOP_APP + "src-tauri/"
DESKTOP_RUST_FILES = {
    "apps/desktop/src/lib/sessions.fixture.json",
    "apps/desktop/src/lib/sessions.operator.fixture.json",
    "apps/desktop/src/lib/sessions.pages.fixture.json",
    "scripts/tests/fixtures/prepared_route.py",
    "scripts/wsl/mars-wsl-setup.ps1",
}
# Rust targets embed or read files from these paths as well as Rust source.
RUST_INPUT_DIRS = (
    "crates/",
    DESKTOP_SHELL,
    "docs/",
    "schemas/",
    "scripts/workbench/",
    "scripts/wsl/",
)
RUST_INPUT_FILES = DESKTOP_RUST_FILES | {
    "README.md",
    ".github/SECURITY.md",
    "packaging/darwin-vm/image.nix",
    "scripts/darwin-vm/sign-darwin-vm-manifest.sh",
    "scripts/operator/diagnose-grok-launch.sh",
    "scripts/operator/run-mixed-codex-grok.sh",
}
RUST_CI_DIRS = (
    ".github/workflows/",
    ".github/scripts/",
    "scripts/ci/",
    "scripts/tests/",
)
RUST_CONFIG_NAMES = {"rustfmt.toml", ".rustfmt.toml", "clippy.toml", ".clippy.toml", ".gitattributes"}
ACCOUNT_CORE_DIRS = ("account-manager/", "crates/account-manager/", "crates/coding-agent-manager/")
ACCOUNT_SHARED_FILES = SCOPE_FILES | {
    ".github/workflows/account-manager.yml",
    ".github/workflows/account-manager-release.yml",
}
ACCOUNT_FRONTEND_FILES = ACCOUNT_SHARED_FILES | {
    # The frontend job also checks release versions and Docker COPY inputs.
    "Cargo.toml",
    "Cargo.lock",
    "crates/account-manager/Cargo.toml",
    "scripts/ci/verify_workbench_release.py",
    "scripts/tests/test_workbench_release.py",
}
ACCOUNT_RUST_FILES = ACCOUNT_SHARED_FILES | DESKTOP_RUST_FILES | {
    "Cargo.toml",
    "Cargo.lock",
    "apps/desktop/rust-toolchain.toml",
    "scripts/ci/check_desktop_lockfile.py",
    "scripts/tests/test_desktop_lockfile_sync.py",
    "scripts/tests/test_workbench_package.py",
}
CARGO_FILES = {"Cargo.toml", "Cargo.lock", "deny.toml"}
SUPPLY_CHAIN_NAMES = CARGO_FILES | {"package.json", "package-lock.json"}
SUPPLY_CHAIN_FILES = SCOPE_FILES | {
    ".github/workflows/supply-chain.yml",
    "scripts/ci/check_desktop_supply_chain.py",
    "scripts/ci/check_keyring_crypto.py",
    "scripts/ci/supply_chain_pins.toml",
    "scripts/tests/test_desktop_supply_chain.py",
    "scripts/tests/test_issue_133_supply_chain_pins.py",
    "scripts/tests/test_keyring_crypto.py",
}
MSRV_FILES = SCOPE_FILES | {
    ".github/workflows/issue-118-msrv.yml",
    "scripts/tests/test_issue_118_msrv_workflow.py",
}
FULL_SCOPE = dict.fromkeys(
    ("full_mode", "run_rust_fast", "run_account_manager_frontend", "run_account_manager_rust",
     "run_supply_chain", "run_msrv"),
    True,
)


def classify_paths(paths: list[str]) -> dict[str, bool]:
    if not paths:
        return FULL_SCOPE.copy()

    scope = dict.fromkeys(FULL_SCOPE, False)
    for path in paths:
        name = path.rsplit("/", 1)[-1]
        toolchain = name.startswith("rust-toolchain")
        cargo_config = path.startswith(".cargo/")
        rust_inputs = (
            name.endswith(".rs") or name in CARGO_FILES or toolchain or cargo_config
            or path in RUST_INPUT_FILES or path.startswith(RUST_INPUT_DIRS)
        )
        account_core = path.startswith(ACCOUNT_CORE_DIRS)
        workbench = path.startswith("scripts/workbench/")

        scope["full_mode"] |= (
            path in FULL_RUST_FILES or name in {"flake.nix", "flake.lock"}
            or path.startswith("packaging/darwin-vm/")
        )
        scope["run_rust_fast"] |= rust_inputs or path.startswith(RUST_CI_DIRS) or name in RUST_CONFIG_NAMES
        scope["run_account_manager_frontend"] |= (
            path in ACCOUNT_FRONTEND_FILES or workbench or path.startswith((DESKTOP_APP, "account-manager/"))
        )
        scope["run_account_manager_rust"] |= (
            path in ACCOUNT_RUST_FILES or account_core or workbench or cargo_config
            or (toolchain and "/" not in path) or path.startswith(DESKTOP_SHELL)
        )
        scope["run_supply_chain"] |= (
            path in SUPPLY_CHAIN_FILES or name in SUPPLY_CHAIN_NAMES or account_core or cargo_config or toolchain
        )
        scope["run_msrv"] |= rust_inputs or path in MSRV_FILES
    return scope


def git_output(*args: str) -> bytes:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, timeout=20,
    ).stdout


def changed_paths(merge_sha: str, base_sha: str, head_sha: str) -> list[str]:
    # Depth two includes both parents of GitHub's synthetic merge commit.
    revisions = git_output("rev-list", "--parents", "-n", "1", "HEAD").decode("ascii").split()
    if revisions != [merge_sha, base_sha, head_sha]:
        raise ValueError("Checkout does not match the PR merge commit and its two parents")

    # Keep deletions and both sides of renames. NUL framing preserves unusual path names.
    diff = git_output(
        "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z",
        "HEAD^1", "HEAD", "--",
    )
    if not diff:
        return []
    paths = diff.split(b"\0")
    if paths[-1] or not all(paths[:-1]):
        raise ValueError("Invalid NUL-delimited Git diff")
    return [os.fsdecode(path) for path in paths[:-1]]


def detect_scope() -> tuple[dict[str, bool], str]:
    if os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
        return FULL_SCOPE.copy(), "Non-PR run uses full CI."

    try:
        event_path = Path(os.environ["GITHUB_EVENT_PATH"])
        pull_request = json.loads(event_path.read_text(encoding="utf-8"))["pull_request"]
        labels = pull_request["labels"]
        if not isinstance(labels, list) or not all(isinstance(label["name"], str) for label in labels):
            raise ValueError("Malformed PR labels")
        if any(label["name"] == "ci:full" for label in labels):
            return FULL_SCOPE.copy(), "PR labeled ci:full uses full CI."

        paths = changed_paths(
            os.environ["GITHUB_SHA"], pull_request["base"]["sha"], pull_request["head"]["sha"],
        )
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        return FULL_SCOPE.copy(), "PR event or merge diff could not be verified. Running full CI."

    if not paths:
        return FULL_SCOPE.copy(), "PR merge diff is empty. Running full CI."
    return classify_paths(paths), f"Classified {len(paths)} changed paths from the PR merge commit."


def main() -> None:
    scope, reason = detect_scope()
    print(reason)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        for key, enabled in scope.items():
            value = f"{key}={str(enabled).lower()}"
            print(value)
            print(value, file=output)


if __name__ == "__main__":
    main()
