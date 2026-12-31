"""Guard the manual, unsigned CLI staging workflow using the repository YAML subset."""

from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/mars-cli-release.yml"

sys.path.insert(0, str(ROOT / "scripts/ci"))
import verify_workbench_release as release  # noqa: E402


class CliReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.structure = release._validate_strict_workflow_yaml_subset(cls.text.splitlines(), WORKFLOW)
        cls.lines = [line for _, line in cls.structure]

    def job(self, name):
        start = self.lines.index(f"  {name}:")
        first = self.structure[start][0]
        end = next(
            (number for number, line in self.structure[start + 1:] if not line.startswith("    ")),
            len(self.text.splitlines()) + 1,
        )
        return "\n".join(self.text.splitlines()[first:end - 1])

    def test_dispatch_only(self):
        self.assertEqual([line for line in self.lines if re.match(r"^on\s*:", line)], ["on:"])
        triggers = release._extract_top_level_yaml_block(self.lines, "on")
        self.assertEqual([line for line in triggers if not line.startswith("    ")],
                         ["  workflow_dispatch:"])
        self.assertIn("      release_tag:", triggers)

    def test_read_only(self):
        release._verify_release_workflow_permissions(self.structure, WORKFLOW)
        self.assertEqual(release._extract_top_level_yaml_block(self.lines, "permissions"),
                         ["  contents: read"])

    def test_pinned_actions(self):
        count = release._check_pinned_workflow_actions(WORKFLOW, allow_local_reusable=False)
        self.assertGreaterEqual(count, 3)
        self.assertIn("uses: actions/upload-artifact@", self.job("stage-cli"))

    def test_signing_credentials_refused(self):
        for name in ("preflight", "stage-cli"):
            with self.subTest(job=name):
                job = self.job(name)
                self.assertIn("if compgen -e | LC_ALL=C grep -E '^(APPLE_|TAURI_SIGNING_|WINDOWS_SIGNING_|GPG_)'", job)
                self.assertIn("            exit 1\n          fi", job)
                self.assertIn("persist-credentials: false", job)

    def test_platforms_and_artifacts(self):
        job = self.job("stage-cli")
        self.assertIn("needs: preflight", job)
        self.assertCountEqual(
            re.findall(r"- target: (\S+)\n +os: (\S+)\n +archive: (\S+)", job),
            [
                ("x86_64-unknown-linux-gnu", "ubuntu-latest", "tar.gz"),
                ("aarch64-apple-darwin", "macos-14", "tar.gz"),
                ("x86_64-pc-windows-msvc", "windows-latest", "zip"),
            ],
        )
        self.assertIn('cargo build --locked --release --bin mars --target "$TARGET"', job)
        self.assertIn("len(lines) != 5", job)
        self.assertIn('"source_state=clean"', job)
        self.assertIn('r"cli_tree_sha256=(?:[0-9a-f]{64}|unknown)"', job)
        self.assertIn('"staging-receipt.json"', job)
        self.assertIn('generate-checksums --dir "$stage" --output SHA256SUMS', job)
        self.assertIn('verify-checksums --dir "$stage" --manifest SHA256SUMS', job)
