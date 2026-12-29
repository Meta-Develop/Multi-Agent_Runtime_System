"""Exercise path scopes, shallow PR checkouts, and required workflow contracts."""

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/ci_change_scope.py"
CLASSIFY = "python3 -I -B .github/scripts/ci_change_scope.py"
SPEC = importlib.util.spec_from_file_location("ci_change_scope", SCRIPT)
SCOPE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCOPE)
ACCOUNT_FRONTEND = "run_account_manager_frontend"
ACCOUNT_RUST = "run_account_manager_rust"
FULL = {"full_mode", "run_rust_fast", ACCOUNT_FRONTEND, ACCOUNT_RUST, "run_supply_chain", "run_msrv"}
REQUIRED = {
    "ci.yml": ("required-rust-gate", "Required Rust CI gate"),
    "account-manager.yml": ("required-account-manager-gate", "Required account manager CI gate"),
    "supply-chain.yml": ("audit", "Cargo.lock, RustSec, licenses, bans, and sources"),
    "issue-118-msrv.yml": ("msrv", "Cargo.toml rust-version"),
}
MERGE, BASE, HEAD = "1" * 40, "2" * 40, "3" * 40
RUST_STRING = r'(?:r#*)?"[^"\\\n]+"#*'
MANIFEST_ENV = r'env\s*!\s*\(\s*"CARGO_MANIFEST_DIR"\s*\)'
MANIFEST_CONCAT = (
    rf'concat\s*!\s*\(\s*(?P<manifest>{MANIFEST_ENV}\s*,)?'
    rf'(?P<parts>\s*{RUST_STRING}(?:\s*,\s*{RUST_STRING})*)\s*,?\s*\)'
)
RUST_INCLUDE = re.compile(r'\binclude_(?:str|bytes)\s*!')
INCLUDE_ARGS = re.compile(
    rf'\s*[(\[{{]\s*(?:(?P<literal>{RUST_STRING})|{MANIFEST_CONCAT})\s*,?\s*[)\]}}]'
)
LITERAL_JOIN = rf'\s*\.\s*join\s*\(\s*{RUST_STRING}\s*,?\s*\)'


def enabled(scope):
    return {name for name, value in scope.items() if value}


def pr_event(base=BASE, head=HEAD, labels=()):
    return {"pull_request": {
        "base": {"sha": base}, "head": {"sha": head},
        "labels": [{"name": label} for label in labels],
    }}


def rust_strings(expression):
    return [literal.split('"')[1] for literal in re.findall(RUST_STRING, expression)]


def manifest_reads(source):
    for concat in re.finditer(MANIFEST_CONCAT, source):
        if concat["manifest"]:
            yield Path("".join(rust_strings(concat["parts"])).lstrip("/"))
    for joins in re.findall(rf'{MANIFEST_ENV}\s*\)+((?:{LITERAL_JOIN})+)', source):
        yield Path(*rust_strings(joins))
    # Some tests bind the manifest directory to a local before joining paths.
    for binding in re.finditer(rf'\blet (\w+)\s*=\s*[\w:]+\(\s*{MANIFEST_ENV}\s*\)\s*;', source):
        body = source[binding.end():].split("\n}", 1)[0]
        for joins in re.findall(rf'\b{binding[1]}((?:{LITERAL_JOIN})+)', body):
            yield Path(*rust_strings(joins))


class PathScopeTests(unittest.TestCase):
    def test_path_decisions(self):
        rust = {"run_rust_fast"}
        rust_and_msrv = rust | {"run_msrv"}
        cases = [
            ([".github/REQUIRED_CHECKS.md"], set()),
            (["apps/scope-ui/src/main.js"], set()),
            (["README.md"], rust_and_msrv),
            (["docs/architecture.md"], rust_and_msrv),
            ([".github/SECURITY.md"], rust_and_msrv),
            (["apps/scope-ui/src/main.js", "apps/desktop/src/App.tsx"], {ACCOUNT_FRONTEND}),
            (["apps/scope-ui/src/main.js", "apps/desktop/src/App.tsx",
              "crates/mars/src/scope/placeholder.html"], rust_and_msrv | {ACCOUNT_FRONTEND}),
            (["apps/scope-ui/src/main.js", "apps/desktop/src/App.tsx",
              "crates/mars/src/scope/server.rs"], rust_and_msrv | {ACCOUNT_FRONTEND}),
            (["apps/desktop/src/lib/sessions.fixture.json"], rust_and_msrv | {ACCOUNT_FRONTEND, ACCOUNT_RUST}),
            (["account-manager/frontend.ts"], {ACCOUNT_FRONTEND, ACCOUNT_RUST, "run_supply_chain"}),
            (["crates/coding-agent-manager/src/lib.rs"], FULL - {"full_mode", ACCOUNT_FRONTEND}),
            (["crates/account-manager/src/lib.rs"], FULL - {"full_mode", ACCOUNT_FRONTEND}),
            (["crates/account-manager/Cargo.toml"], FULL - {"full_mode"}),
            (["Cargo.toml"], FULL - {"full_mode"}),
            (["Cargo.lock"], FULL - {"full_mode"}),
            (["apps/desktop/src-tauri/Cargo.lock"], FULL - {"full_mode"}),
            (["deny.toml"], rust | {"run_msrv", "run_supply_chain"}),
            (["some/nested/Cargo.toml", "some/nested/deny.toml"],
             rust | {"run_msrv", "run_supply_chain"}),
            (["apps/scope-ui/package-lock.json"], {"run_supply_chain"}),
            (["some/nested/package.json"], {"run_supply_chain"}),
            ([".github/workflows/ci.yml"], rust),
            (["schemas/contract-first-v1.schema.json"], rust_and_msrv),
            ([".github/workflows/account-manager.yml"], rust | {ACCOUNT_FRONTEND, ACCOUNT_RUST}),
            ([".github/workflows/supply-chain.yml"], rust | {"run_supply_chain"}),
            ([".github/workflows/issue-118-msrv.yml"], rust | {"run_msrv"}),
            ([".github/scripts/ci_change_scope.py"], FULL - {"full_mode"}),
            (["scripts/ci/supply_chain_pins.toml"], rust | {"run_supply_chain"}),
            (["scripts/ci/verify_workbench_release.py"], rust | {ACCOUNT_FRONTEND}),
            ([".cargo/audit.toml"], FULL - {"full_mode", ACCOUNT_FRONTEND}),
            (["rust-toolchain.toml"], FULL - {"full_mode", ACCOUNT_FRONTEND}),
            ([], FULL),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(enabled(SCOPE.classify_paths(paths)), expected)

    def test_rust_file_dependencies_select_ci(self):
        # Git covers both workspaces and any new members without walking build outputs.
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.rs"],
            cwd=ROOT,
        )
        sources = [ROOT / os.fsdecode(path) for path in paths.split(b"\0") if path]
        self.assertTrue(sources)
        for source in sources:
            if not source.is_file():
                continue
            contents = source.read_text(encoding="utf-8")
            manifest_dir = next(parent for parent in source.parents if (parent / "Cargo.toml").is_file())
            for include in RUST_INCLUDE.finditer(contents):
                with self.subTest(source=source.relative_to(ROOT), line=contents.count("\n", 0, include.start()) + 1):
                    args = INCLUDE_ARGS.match(contents, include.end())
                    self.assertIsNotNone(args, "Extend the CI dependency scan for this Rust include")
                    path = "".join(rust_strings(args["literal"] or args["parts"]))
                    target = manifest_dir / path.lstrip("/") if args["manifest"] else source.parent / path
                    path = Path(os.path.normpath(target)).relative_to(ROOT).as_posix()
                    scope = SCOPE.classify_paths([path])
                    self.assertTrue(scope["run_rust_fast"], path)
                    self.assertTrue(scope["run_msrv"], path)
                    if source.is_relative_to(ROOT / "apps/desktop/src-tauri"):
                        self.assertTrue(scope[ACCOUNT_RUST], path)
            for reference in manifest_reads(contents):
                if reference.parts[:1] != ("..",):
                    continue
                target = Path(os.path.normpath(manifest_dir / reference))
                # Runtime probes of the checkout root and generated Cargo output are not inputs.
                if target in (ROOT, ROOT / "target"):
                    continue
                path = target.relative_to(ROOT).as_posix()
                if target.is_dir():
                    path += "/"
                with self.subTest(source=source.relative_to(ROOT), path=path):
                    self.assertTrue(SCOPE.classify_paths([path])["run_rust_fast"])

    def test_account_manager_frontend_and_rust_inputs(self):
        paths_by_scope = (
            ({ACCOUNT_FRONTEND}, (
                "apps/desktop/vite.config.ts",
                "apps/desktop/public/logo.png",
                "scripts/tests/test_workbench_release.py",
            )),
            ({ACCOUNT_RUST}, (
                "rust-toolchain",
                "rust-toolchain.override",
                "scripts/ci/check_desktop_lockfile.py",
                "scripts/tests/test_desktop_lockfile_sync.py",
                "scripts/tests/test_workbench_package.py",
            )),
            ({ACCOUNT_FRONTEND, ACCOUNT_RUST}, (
                "apps/desktop/src-tauri/src/lib.rs",
                "apps/desktop/rust-toolchain.toml",
                "scripts/workbench/workbench-package.py",
                ".github/workflows/account-manager-release.yml",
                "scripts/tests/test_ci_change_scope.py",
            )),
        )
        for expected, paths in paths_by_scope:
            for path in paths:
                with self.subTest(path=path):
                    scope = SCOPE.classify_paths([path])
                    self.assertEqual(enabled(scope) & {ACCOUNT_FRONTEND, ACCOUNT_RUST}, expected)
                    self.assertFalse(scope["full_mode"])

    def test_nix_and_shard_inputs_select_full_rust_ci(self):
        for path in (
            "flake.nix", "flake.lock", "packaging/darwin-vm/image.nix", ".github/workflows/nix-package.yml",
            ".github/scripts/linux_ci_library_shards.py", ".github/scripts/linux_ci_cargo_test_partition.py",
            ".github/scripts/run-linux-ci-cargo-test-partition.sh",
        ):
            with self.subTest(path=path):
                self.assertTrue(SCOPE.classify_paths([path])["full_mode"])

    def test_non_pr_events_select_full_without_reading_diff(self):
        for event in ("push", "workflow_dispatch", "schedule", ""):
            with self.subTest(event=event), patch.dict(os.environ, {"GITHUB_EVENT_NAME": event}):
                with patch.object(SCOPE, "changed_paths") as diff:
                    self.assertEqual(enabled(SCOPE.detect_scope()[0]), FULL)
                diff.assert_not_called()

    def test_label_and_untrustworthy_pr_inputs(self):
        parents = f"{MERGE} {BASE} {HEAD}\n".encode("ascii")
        cases = [
            (pr_event(labels=["ci:full"]), [], FULL),
            (pr_event(labels=["other"]), [parents, b".github/REQUIRED_CHECKS.md\0"], set()),
            (pr_event(), [parents, b"docs/spaces\nquoted.md\0"], {"run_rust_fast", "run_msrv"}),
            (pr_event(), [parents, b""], FULL),
            (pr_event(), [parents, b"docs/incomplete.md"], FULL),
            (pr_event(), [b""], FULL),
            (pr_event(), [f"{MERGE} {HEAD} {BASE}\n".encode("ascii")], FULL),
            (pr_event(), [subprocess.CalledProcessError(128, "git")], FULL),
            (pr_event(), [parents, subprocess.CalledProcessError(128, "git")], FULL),
            (pr_event(), [subprocess.TimeoutExpired("git", 20)], FULL),
            ({}, [], FULL),
        ]
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory) / "event.json"
            env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(event_path), "GITHUB_SHA": MERGE}
            with patch.dict(os.environ, env):
                for event, replies, expected in cases:
                    with self.subTest(event=event, replies=replies):
                        event_path.write_text(json.dumps(event), encoding="utf-8")
                        with patch.object(SCOPE, "git_output", side_effect=replies) as git:
                            self.assertEqual(enabled(SCOPE.detect_scope()[0]), expected)
                        self.assertEqual(git.call_count, len(replies))

                event_path.write_text("{invalid JSON", encoding="utf-8")
                self.assertEqual(enabled(SCOPE.detect_scope()[0]), FULL)
                with patch.dict(os.environ, {"GITHUB_EVENT_PATH": str(event_path.with_suffix(".missing"))}):
                    self.assertEqual(enabled(SCOPE.detect_scope()[0]), FULL)

    def test_depth_two_merge_diff_is_offline_and_keeps_rename_source(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory).resolve()
            origin = temp / "source.git"
            subprocess.run(["git", "init", "--quiet", "--bare", str(origin)], check=True)
            commits = [
                ("topic", 1, "", "M 100644 inline README.md\ndata 1\nx\n"),
                ("base", 2, "from :1\n", "M 100644 inline base-only.rs\ndata 1\nx\n"),
                ("topic", 3, "from :1\n", "R README.md README.old\n"),
                ("merge-result", 4, "from :2\nmerge :3\n", "R README.md README.old\n"),
            ]
            stream = "".join(
                f"commit refs/heads/{branch}\nmark :{mark}\n"
                f"committer CI <ci@example.invalid> 1700000000 +0000\ndata 0\n\n{parents}{changes}\n"
                for branch, mark, parents, changes in commits
            )
            subprocess.run(["git", "fast-import", "--quiet"], input=stream, text=True, cwd=origin, check=True)
            merge, base, head = subprocess.check_output(
                ["git", "rev-parse", "merge-result", "base", "topic"], cwd=origin, text=True,
            ).splitlines()
            event = temp / "event.json"
            event.write_text(json.dumps(pr_event(base, head)), encoding="utf-8")
            for depth in (2, 1):
                with self.subTest(depth=depth):
                    checkout = temp / f"clone-{depth}"
                    subprocess.run([
                        "git", "clone", "--quiet", f"--depth={depth}", "--branch=merge-result",
                        origin.as_uri(), str(checkout),
                    ], check=True)
                    output = temp / f"output-{depth}"
                    result = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT)], cwd=checkout, env={
                        **os.environ, "GITHUB_EVENT_NAME": "pull_request", "GITHUB_SHA": merge,
                        "GITHUB_EVENT_PATH": str(event), "GITHUB_OUTPUT": str(output),
                    }, check=True, capture_output=True, text=True)
                    expected = {"run_rust_fast", "run_msrv"} if depth == 2 else FULL
                    self.assertEqual(set(output.read_text().splitlines()), {
                        f"{name}={'true' if name in expected else 'false'}" for name in FULL
                    })
                    if depth == 2:
                        self.assertIn("Classified 2 changed paths", result.stdout)


@unittest.skipUnless(shutil.which("ruby"), "Ruby Psych is required to parse workflow YAML")
class WorkflowScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Psych resolves the YAML 1.1 key `on` to true. Use its spelling in the JSON below.
        source = subprocess.check_output([
            "ruby", "-rpsych", "-rjson", "-e",
            "puts JSON.generate(ARGV.to_h { |path| [File.basename(path), Psych.safe_load(File.read(path))] })",
            *[str(ROOT / ".github/workflows" / name) for name in REQUIRED],
        ], text=True)
        cls.workflows = json.loads(source)

    def test_yaml_required_contexts_and_triggers(self):
        contexts = [context for _, context in REQUIRED.values()]
        docs = (ROOT / ".github/REQUIRED_CHECKS.md").read_text(encoding="utf-8")
        self.assertCountEqual(re.findall(r"^- `([^`]+)`$", docs, re.MULTILINE), contexts)
        found = []
        for filename, (job, context) in REQUIRED.items():
            with self.subTest(workflow=filename):
                workflow = self.workflows[filename]
                self.assertEqual(workflow["jobs"][job]["name"], context)
                found.extend(job["name"] for job in workflow["jobs"].values() if job.get("name") in contexts)
                triggers = workflow["true"]
                self.assertEqual(triggers["pull_request"], {
                    "types": ["opened", "synchronize", "reopened", "labeled", "unlabeled"],
                })
                push = {"branches": ["main"], "tags": ["**"]}
                if filename != "ci.yml":
                    push["paths-ignore"] = ["maco-coordination.json"]
                self.assertEqual(triggers["push"], push)
                self.assertIn("workflow_dispatch", triggers)
                self.assertEqual("schedule" in triggers, filename == "supply-chain.yml")
        self.assertCountEqual(found, contexts)

    def test_classification_is_unconditional_and_uses_the_merge_checkout(self):
        scopes = {"ci.yml": "changes", "account-manager.yml": "changes", "supply-chain.yml": "audit",
                  "issue-118-msrv.yml": "msrv"}
        for filename, job_id in scopes.items():
            with self.subTest(workflow=filename):
                job = self.workflows[filename]["jobs"][job_id]
                self.assertNotIn("if", job)
                self.assertNotIn("continue-on-error", job)
                checkout, scope, *rest = job["steps"]
                self.assertRegex(checkout["uses"], r"^actions/checkout@[a-f0-9]{40}$")
                self.assertEqual(checkout["with"], {"fetch-depth": 2, "persist-credentials": False})
                for step in (checkout, scope):
                    self.assertNotIn("if", step)
                    self.assertNotIn("continue-on-error", step)
                self.assertEqual(scope["id"], "scope")
                self.assertEqual(scope["run"], CLASSIFY)
                if filename in {"supply-chain.yml", "issue-118-msrv.yml"}:
                    self.assertEqual(set(self.workflows[filename]["jobs"]), {job_id})
                    output = "run_msrv" if job_id == "msrv" else "run_supply_chain"
                    self.assertGreater(len(rest), 0)
                    for step in rest:
                        self.assertEqual(step["if"], f"steps.scope.outputs.{output} != 'false'")
                        self.assertNotIn("continue-on-error", step)

    def test_rust_job_conditions_and_always_on_checks(self):
        jobs = self.workflows["ci.yml"]["jobs"]
        for job in ("repository-portability", "scope-ui"):
            self.assertNotIn("if", jobs[job])
            self.assertNotIn("needs", jobs[job])
        for job in ("nix-package", "portable-build"):
            self.assertEqual(jobs[job]["if"], "needs.changes.outputs.full_mode != 'false'")
        for job in ("linux-library", "linux-integration"):
            self.assertEqual(jobs[job]["needs"], "nix-package")
            self.assertNotIn("if", jobs[job])
        self.assertEqual(jobs["linux-gate"]["if"],
                         "always() && needs.changes.result == 'success' && needs.changes.outputs.full_mode != 'false'")
        fast = jobs["pr-rust-fast"]
        self.assertEqual(fast["needs"], "changes")
        self.assertEqual(fast["if"], "needs.changes.outputs.full_mode == 'false'")
        self.assertEqual(fast["env"]["RUN_RUST_FAST"], "${{ needs.changes.outputs.run_rust_fast }}")
        skip, *checks = fast["steps"]
        self.assertEqual(skip["if"], "env.RUN_RUST_FAST == 'false'")
        self.assertTrue(skip["run"].startswith("echo "))
        for step in checks:
            self.assertEqual(step["if"], "env.RUN_RUST_FAST != 'false'")
            self.assertNotIn("continue-on-error", step)

    def test_account_manager_job_conditions(self):
        jobs = self.workflows["account-manager.yml"]["jobs"]
        self.assertEqual(jobs["changes"]["outputs"], {
            ACCOUNT_FRONTEND: "${{ steps.scope.outputs.run_account_manager_frontend }}",
            ACCOUNT_RUST: "${{ steps.scope.outputs.run_account_manager_rust }}",
            "account_manager_full_mode": "${{ steps.scope.outputs.full_mode }}",
        })
        for job, scope, needs in (
            ("desktop-lock", ACCOUNT_RUST, "changes"),
            ("frontend", ACCOUNT_FRONTEND, "changes"),
            ("rust", ACCOUNT_RUST, ["changes", "desktop-lock"]),
        ):
            with self.subTest(job=job):
                self.assertEqual(jobs[job]["if"], f"needs.changes.outputs.{scope} != 'false'")
                self.assertEqual(jobs[job]["needs"], needs)
                self.assertNotIn("continue-on-error", jobs[job])

    def test_account_manager_rust_matrix_keeps_both_modes_on_each_selected_os(self):
        rust = self.workflows["account-manager.yml"]["jobs"]["rust"]
        self.assertEqual(rust["runs-on"], "${{ matrix.os }}")
        self.assertFalse(rust["strategy"]["fail-fast"])
        matrix = rust["strategy"]["matrix"]
        self.assertEqual(set(matrix), {"os", "mode"})
        self.assertEqual(matrix["mode"], ["desktop", "headless"])
        self.assertEqual(
            matrix["os"],
            "${{ fromJSON(needs.changes.outputs.account_manager_full_mode == 'false' && "
            "'[\"ubuntu-latest\"]' || '[\"ubuntu-latest\",\"macos-latest\",\"windows-latest\"]') }}",
        )

    @unittest.skipUnless(shutil.which("bash"), "Bash is required to run gate scripts")
    def test_required_gates_reject_missing_mode_and_unsuccessful_dependencies(self):
        shared_rust = {"CHANGES_RESULT", "PORTABILITY_RESULT", "SCOPE_UI_RESULT"}
        cases = [
            ("ci.yml", {"FULL_MODE": "true"}, shared_rust | {"PACKAGE_RESULT", "LINUX_RESULT", "PORTABLE_RESULT"}),
            ("ci.yml", {"FULL_MODE": "false"}, shared_rust | {"FAST_RESULT"}),
        ]
        for full_mode, frontend, rust in (
            ("true", True, True),
            ("false", True, True),
            ("false", True, False),
            ("false", False, True),
            ("false", False, False),
            ("true", False, False),
        ):
            modes = {
                "ACCOUNT_MANAGER_FULL_MODE": full_mode,
                "RUN_ACCOUNT_MANAGER_FRONTEND": str(frontend).lower(),
                "RUN_ACCOUNT_MANAGER_RUST": str(rust).lower(),
            }
            required = {"CHANGES_RESULT"}
            if frontend:
                required.add("FRONTEND_RESULT")
            if rust:
                required.update(("LOCK_RESULT", "RUST_RESULT"))
            cases.append(("account-manager.yml", modes, required))

        for filename, modes, required in cases:
            gate = self.workflows[filename]["jobs"][REQUIRED[filename][0]]
            self.assertEqual(gate["if"], "always()")
            step, = gate["steps"]
            self.assertNotIn("if", step)
            self.assertNotIn("continue-on-error", gate)
            self.assertNotIn("continue-on-error", step)
            results = {key: "success" if key in required else "skipped" for key in step["env"]}
            self.assertCountEqual(gate["needs"], {
                expression.split(".")[1] for expression in step["env"].values()
            })
            results.update(modes)
            mutations = [{}]
            mutations.extend({key: value} for key in modes for value in ("", "invalid"))
            checked_results = step["env"].keys() - modes.keys() if filename == "account-manager.yml" else required
            mutations.extend(
                {key: status} for key in checked_results
                for status in ("success", "failure", "cancelled", "skipped", "")
                if status != results[key]
            )
            for overrides in mutations:
                with self.subTest(workflow=filename, modes=modes, overrides=overrides):
                    result = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True,
                                            env={**os.environ, **results, **overrides}, text=True)
                    self.assertEqual(result.returncode == 0, not overrides, result.stdout + result.stderr)
