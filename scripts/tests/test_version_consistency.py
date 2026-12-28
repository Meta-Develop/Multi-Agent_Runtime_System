import re
import tomllib
import unittest
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
HELPER_VERSION_RE = re.compile(r'^\s*private\s+let\s+helperVersion\s*=\s*"([^"]+)"\s*$', re.MULTILINE)


def read_root_package_version() -> str:
    with (REPOSITORY_ROOT / "crates" / "mars" / "Cargo.toml").open(
        "rb"
    ) as manifest_file:
        manifest = tomllib.load(manifest_file)
    return manifest["package"]["version"]


class VersionConsistencyTests(unittest.TestCase):
    def test_cargo_toml_version_is_valid_semver(self) -> None:
        version = read_root_package_version()
        self.assertRegex(
            version,
            SEMVER_RE,
            f"Cargo.toml [package].version must follow SemVer 2.0.0: {version!r}",
        )

    def test_cargo_lock_matches_cargo_toml_version(self) -> None:
        expected = read_root_package_version()
        with (REPOSITORY_ROOT / "Cargo.lock").open("rb") as lock_file:
            lock = tomllib.load(lock_file)
        matches = [
            pkg["version"]
            for pkg in lock.get("package", [])
            if pkg.get("name") == "multi-agent-runtime-system"
        ]
        self.assertEqual(
            [expected],
            matches,
            "Cargo.lock version for multi-agent-runtime-system must match Cargo.toml",
        )

    def test_deny_toml_license_exception_matches_cargo_toml_version(self) -> None:
        expected = f"multi-agent-runtime-system@{read_root_package_version()}"
        with (REPOSITORY_ROOT / "deny.toml").open("rb") as deny_file:
            deny = tomllib.load(deny_file)
        matches = [
            entry.get("crate")
            for entry in deny.get("licenses", {}).get("exceptions", [])
            if entry.get("crate", "").startswith("multi-agent-runtime-system@")
        ]
        self.assertEqual(
            [expected],
            matches,
            "deny.toml AGPL license exception must pin the current multi-agent-runtime-system version",
        )

    def test_darwin_vm_helper_version_matches_cargo_toml_version(self) -> None:
        expected = read_root_package_version()
        helper_src = (
            REPOSITORY_ROOT / "packaging" / "darwin-vm" / "Helper.swift"
        ).read_text(encoding="utf-8")
        match = HELPER_VERSION_RE.search(helper_src)
        self.assertIsNotNone(
            match,
            "packaging/darwin-vm/Helper.swift must define `private let helperVersion = \"...\"`",
        )
        assert match is not None
        self.assertEqual(
            expected,
            match.group(1),
            "packaging/darwin-vm/Helper.swift helperVersion must match Cargo.toml version",
        )

    def test_release_notes_documents_current_version(self) -> None:
        version = read_root_package_version()
        base_version = version.split("-", 1)[0].split("+", 1)[0]
        notes = (REPOSITORY_ROOT / "RELEASE_NOTES.md").read_text(encoding="utf-8")
        headings = {
            line[3:].strip()
            for line in notes.splitlines()
            if line.startswith("## ")
        }
        accepted = {version, base_version} if version != base_version else {version}
        self.assertTrue(
            bool(headings & accepted),
            f"RELEASE_NOTES.md must contain a `## {version}` section (found headings: {sorted(headings)})",
        )


if __name__ == "__main__":
    unittest.main()
