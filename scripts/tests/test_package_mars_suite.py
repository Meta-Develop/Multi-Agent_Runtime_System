"""Unit tests for scripts/package-mars-suite.py (pure helpers and tempdir installs)."""

import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "package-mars-suite.py"

_spec = importlib.util.spec_from_file_location("package_mars_suite", SCRIPT)
suite = importlib.util.module_from_spec(_spec)
sys.modules["package_mars_suite"] = suite
_spec.loader.exec_module(suite)

POSIX = os.name == "posix"
VERSION = "9.8.7"


def write_cargo(root: Path, version: str = VERSION) -> None:
    (root / "crates" / "mars").mkdir(parents=True, exist_ok=True)
    (root / "crates" / "mars" / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["."]\n\n[package]\nname = "x"\n'
        f'version = "{version}" # release\nedition = "2021"\n\n'
        '[dependencies]\nfoo = { version = "1.0.0" }\n',
        encoding="utf-8",
    )


def write_fake_mars(path: Path, first_line: str = None, extra: str = "") -> Path:
    first_line = first_line or f"mars {VERSION}"
    path.write_text(
        f"#!/bin/sh\nprintf '%s\\n' '{first_line}' 'package_version={VERSION}'{extra}\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def copy_tree_plain(src: Path, dest: Path) -> None:
    shutil.copytree(src, dest, symlinks=True)


class PureHelperTests(unittest.TestCase):
    def test_sidecar_filename_mapping(self):
        cases = {
            "aarch64-apple-darwin": "mars-aarch64-apple-darwin",
            "x86_64-apple-darwin": "mars-x86_64-apple-darwin",
            "x86_64-unknown-linux-gnu": "mars-x86_64-unknown-linux-gnu",
            "x86_64-pc-windows-msvc": "mars-x86_64-pc-windows-msvc.exe",
            "aarch64-pc-windows-msvc": "mars-aarch64-pc-windows-msvc.exe",
        }
        for triple, expected in cases.items():
            with self.subTest(triple=triple):
                self.assertEqual(suite.sidecar_filename(triple), expected)
        self.assertEqual(suite.cli_binary_name("x86_64-pc-windows-msvc"), "mars.exe")
        self.assertEqual(suite.cli_binary_name("aarch64-apple-darwin"), "mars")

    def test_invalid_triples_rejected(self):
        for bad in ("", "x86_64", "../evil-x-y", "a/b-c-d", "a b-c-d", "x86_64-apple-darwin/../x", "a--b-c"):
            with self.subTest(triple=bad), self.assertRaises(suite.SuiteError):
                suite.sidecar_filename(bad)

    def test_read_package_version_ignores_other_tables(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_cargo(Path(tmp))
            self.assertEqual(suite.read_package_version(Path(tmp) / "crates" / "mars" / "Cargo.toml"), VERSION)

    def test_read_package_version_missing_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text('[workspace]\nmembers = []\n[dependencies]\nversion = "1.0.0"\n')
            with self.assertRaises(suite.SuiteError):
                suite.read_package_version(manifest)
            with self.assertRaises(suite.SuiteError):
                suite.read_package_version(Path(tmp) / "missing.toml")

    def test_reads_real_repo_version(self):
        version = suite.read_package_version(ROOT / "crates" / "mars" / "Cargo.toml")
        self.assertRegex(version, r"^\d+\.\d+\.\d+")

    def test_version_output_validation(self):
        good = f"mars {VERSION}\npackage_version={VERSION}\nsource_revision=abc\nsource_state=clean\n"
        self.assertEqual(suite.validate_mars_version_output(good, VERSION)[0], f"mars {VERSION}")
        suite.validate_mars_version_output(f"mars {VERSION}\n", VERSION)
        suite.validate_mars_version_output(f"mars {VERSION}\r\npackage_version={VERSION}\r\n", VERSION)
        for bad in (
            "",
            "\n",
            "mars 0.0.1\n",
            f"not-mars {VERSION}\n",
            f"mars {VERSION}x\n",
            f"mars {VERSION}\npackage_version=0.0.1\n",
            f"\nmars {VERSION}\n",
        ):
            with self.subTest(output=bad), self.assertRaises(suite.SuiteError):
                suite.validate_mars_version_output(bad, VERSION)

    def test_parse_bundles(self):
        self.assertEqual(suite.parse_bundles("deb, rpm,deb"), ["deb", "rpm"])
        for bad in ("", "deb,", "msi", "dmg;rm"):
            with self.subTest(value=bad), self.assertRaises(suite.SuiteError):
                suite.parse_bundles(bad)

    def test_tauri_command_shape(self):
        command = suite.tauri_build_command("npx", "x86_64-pc-windows-msvc", ["nsis"], no_sign=True)
        self.assertEqual(
            command,
            [
                "npx", "tauri", "build", "--ci", "--config", "src-tauri/tauri.suite.conf.json",
                "--features", "desktop", "--target", "x86_64-pc-windows-msvc", "--bundles", "nsis",
                "--no-sign", "--", "--locked",
            ],
        )
        signed = suite.tauri_build_command("npx", "aarch64-apple-darwin", ["dmg", "app"], no_sign=False)
        self.assertNotIn("--no-sign", signed)
        self.assertEqual(signed[-2:], ["--", "--locked"])
        self.assertIn("dmg,app", signed)

    def test_find_bundle_artifacts(self):
        triple = "aarch64-apple-darwin"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(suite.SuiteError):
                suite.find_bundle_artifacts(root, triple, ["dmg"])
            base = suite.bundle_root(root, triple)
            (base / "dmg").mkdir(parents=True)
            (base / "dmg" / "MARS Desktop_1.0.0_aarch64.dmg").write_bytes(b"d")
            (base / "macos" / "MARS Desktop.app").mkdir(parents=True)
            found = suite.find_bundle_artifacts(root, triple, ["dmg", "app"])
            self.assertEqual([p.name for p in found["dmg"]], ["MARS Desktop_1.0.0_aarch64.dmg"])
            self.assertEqual([p.name for p in found["app"]], ["MARS Desktop.app"])
            with self.assertRaises(suite.SuiteError):
                suite.find_bundle_artifacts(root, triple, ["dmg", "deb"])


@unittest.skipUnless(POSIX, "uses POSIX file modes, symlinks and shell stubs")
class StagingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        write_cargo(self.root)
        (self.root / "apps" / "desktop" / "src-tauri").mkdir(parents=True)
        self.binaries = self.root / "apps" / "desktop" / "src-tauri" / "binaries"

    def test_stage_sidecar_copies_with_mode_and_replaces(self):
        src = self.root / "mars-src"
        src.write_bytes(b"one")
        src.chmod(0o600)
        dest = suite.stage_sidecar(src, self.binaries, "aarch64-apple-darwin")
        self.assertEqual(dest, self.binaries / "mars-aarch64-apple-darwin")
        self.assertEqual(dest.read_bytes(), b"one")
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o755)
        src.write_bytes(b"two")
        suite.stage_sidecar(src, self.binaries, "aarch64-apple-darwin")
        self.assertEqual(dest.read_bytes(), b"two")
        self.assertEqual([p.name for p in self.binaries.iterdir()], ["mars-aarch64-apple-darwin"])

    def test_stage_sidecar_windows_name(self):
        src = self.root / "mars.exe"
        src.write_bytes(b"MZ")
        dest = suite.stage_sidecar(src, self.binaries, "x86_64-pc-windows-msvc")
        self.assertEqual(dest.name, "mars-x86_64-pc-windows-msvc.exe")

    def test_stage_sidecar_refuses_symlinks(self):
        src = self.root / "mars-src"
        src.write_bytes(b"bin")
        victim = self.root / "victim"
        victim.write_bytes(b"keep")
        # Symlinked destination file.
        self.binaries.mkdir()
        (self.binaries / "mars-x86_64-unknown-linux-gnu").symlink_to(victim)
        with self.assertRaises(suite.SuiteError):
            suite.stage_sidecar(src, self.binaries, "x86_64-unknown-linux-gnu")
        self.assertEqual(victim.read_bytes(), b"keep")
        # Symlinked source.
        link_src = self.root / "link-src"
        link_src.symlink_to(src)
        with self.assertRaises(suite.SuiteError):
            suite.stage_sidecar(link_src, self.binaries, "aarch64-apple-darwin")
        # Symlinked binaries directory.
        shutil.rmtree(self.binaries)
        real = self.root / "elsewhere"
        real.mkdir()
        self.binaries.symlink_to(real)
        with self.assertRaises(suite.SuiteError):
            suite.stage_sidecar(src, self.binaries, "aarch64-apple-darwin")
        self.assertEqual(list(real.iterdir()), [])

    def test_stage_sidecar_cleans_temp_on_failure(self):
        src = self.root / "mars-src"
        src.write_bytes(b"bin")
        with mock.patch.object(suite.os, "replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                suite.stage_sidecar(src, self.binaries, "aarch64-apple-darwin")
        self.assertEqual(list(self.binaries.iterdir()), [])

    def test_stage_cli_with_mars_bin_verifies_version(self):
        mars = write_fake_mars(self.root / "mars")
        summary = suite.stage_cli(self.root, "aarch64-apple-darwin", mars_bin=mars, build=False, skip_version_exec=False)
        self.assertTrue(summary["version_checked"])
        self.assertEqual(summary["version"], VERSION)
        self.assertTrue((self.binaries / "mars-aarch64-apple-darwin").is_file())

    def test_stage_cli_rejects_wrong_version_without_staging(self):
        mars = write_fake_mars(self.root / "mars", first_line="mars 0.0.1")
        with self.assertRaises(suite.SuiteError):
            suite.stage_cli(self.root, "aarch64-apple-darwin", mars_bin=mars, build=False, skip_version_exec=False)
        self.assertFalse(self.binaries.exists())

    def test_stage_cli_rejects_failing_binary(self):
        mars = self.root / "mars"
        mars.write_text("#!/bin/sh\nexit 3\n")
        mars.chmod(0o755)
        with self.assertRaises(suite.SuiteError):
            suite.stage_cli(self.root, "aarch64-apple-darwin", mars_bin=mars, build=False, skip_version_exec=False)

    def test_stage_cli_skip_version_exec_never_runs_binary(self):
        marker = self.root / "ran"
        mars = self.root / "mars"
        mars.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        mars.chmod(0o755)
        summary = suite.stage_cli(
            self.root, "x86_64-apple-darwin", mars_bin=mars, build=False, skip_version_exec=True
        )
        self.assertFalse(summary["version_checked"])
        self.assertFalse(marker.exists())
        self.assertTrue((self.binaries / "mars-x86_64-apple-darwin").is_file())

    def test_stage_cli_requires_exactly_one_source(self):
        mars = write_fake_mars(self.root / "mars")
        with self.assertRaises(suite.SuiteError):
            suite.stage_cli(self.root, "aarch64-apple-darwin", mars_bin=None, build=False, skip_version_exec=False)
        with self.assertRaises(suite.SuiteError):
            suite.stage_cli(self.root, "aarch64-apple-darwin", mars_bin=mars, build=True, skip_version_exec=False)

    def test_stage_cli_build_uses_cargo_output(self):
        built = suite.cargo_binary_path(self.root, "aarch64-apple-darwin")
        built.parent.mkdir(parents=True)
        write_fake_mars(built)
        with mock.patch.object(suite, "build_cli", return_value=built) as build_cli:
            summary = suite.stage_cli(
                self.root, "aarch64-apple-darwin", mars_bin=None, build=True, skip_version_exec=False
            )
        build_cli.assert_called_once_with(self.root, "aarch64-apple-darwin")
        self.assertEqual(summary["source"], str(built))

    def test_cli_entry_reports_errors_with_nonzero_status(self):
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            code = suite.main(["stage-cli", "--target", "bad", "--mars-bin", str(self.root / "nope")])
        self.assertEqual(code, 1)
        self.assertIn("error:", err.getvalue())


@unittest.skipUnless(POSIX, "uses POSIX symlinks and shell stubs")
class MacInstallTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.apps = self.root / "Applications"
        self.apps.mkdir()
        self.bin = self.root / "home" / ".local" / "bin"

    def make_app(self, parent: Path, marker: str, version_line: str = None) -> Path:
        app = parent / suite.APP_BUNDLE_NAME
        macos = app / "Contents" / "MacOS"
        macos.mkdir(parents=True)
        write_fake_mars(macos / "mars", first_line=version_line)
        (app / "Contents" / "marker").write_text(marker)
        return app

    def test_install_app_bundle_fresh_and_swap(self):
        (self.root / "build").mkdir()
        src = self.make_app(self.root / "build", "new")
        first = suite.install_app_bundle(src, self.apps, copy_tree_plain)
        self.assertIsNone(first.backup)
        first.commit()
        dest = self.apps / suite.APP_BUNDLE_NAME
        self.assertEqual((dest / "Contents" / "marker").read_text(), "new")
        (src / "Contents" / "marker").write_text("newer")
        second = suite.install_app_bundle(src, self.apps, copy_tree_plain)
        self.assertIsNotNone(second.backup)
        self.assertEqual((second.backup / "Contents" / "marker").read_text(), "new")
        self.assertEqual((dest / "Contents" / "marker").read_text(), "newer")
        second.commit()
        self.assertEqual(sorted(p.name for p in self.apps.iterdir()), [suite.APP_BUNDLE_NAME])

    def test_install_app_bundle_rollback_restores_previous(self):
        (self.root / "build").mkdir()
        src = self.make_app(self.root / "build", "v2")
        old = self.make_app(self.apps, "v1")
        install = suite.install_app_bundle(src, self.apps, copy_tree_plain)
        self.assertEqual((old / "Contents" / "marker").read_text(), "v2")
        install.rollback()
        self.assertEqual((old / "Contents" / "marker").read_text(), "v1")
        self.assertEqual(sorted(p.name for p in self.apps.iterdir()), [suite.APP_BUNDLE_NAME])

    def test_install_app_bundle_copy_failure_leaves_existing_untouched(self):
        (self.root / "build").mkdir()
        src = self.make_app(self.root / "build", "v2")
        old = self.make_app(self.apps, "v1")

        def failing_copy(s, d):
            d.mkdir()
            raise OSError("disk full")

        with self.assertRaises(OSError):
            suite.install_app_bundle(src, self.apps, failing_copy)
        self.assertEqual((old / "Contents" / "marker").read_text(), "v1")
        self.assertEqual(sorted(p.name for p in self.apps.iterdir()), [suite.APP_BUNDLE_NAME])

    def test_install_app_bundle_swap_failure_restores_backup(self):
        (self.root / "build").mkdir()
        src = self.make_app(self.root / "build", "v2")
        old = self.make_app(self.apps, "v1")
        real_rename = os.rename
        calls = []

        def flaky_rename(a, b):
            calls.append((a, b))
            if len(calls) == 2:  # staging -> dest
                raise OSError("rename failed")
            return real_rename(a, b)

        with mock.patch.object(suite.os, "rename", side_effect=flaky_rename):
            with self.assertRaises(OSError):
                suite.install_app_bundle(src, self.apps, copy_tree_plain)
        self.assertEqual((old / "Contents" / "marker").read_text(), "v1")
        self.assertEqual(sorted(p.name for p in self.apps.iterdir()), [suite.APP_BUNDLE_NAME])

    def test_install_app_bundle_refuses_symlinked_destination_and_stale_scratch(self):
        (self.root / "build").mkdir()
        src = self.make_app(self.root / "build", "v2")
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (self.apps / suite.APP_BUNDLE_NAME).symlink_to(elsewhere)
        with self.assertRaises(suite.SuiteError):
            suite.install_app_bundle(src, self.apps, copy_tree_plain)
        (self.apps / suite.APP_BUNDLE_NAME).unlink()
        (self.apps / f".{suite.APP_BUNDLE_NAME}.staging-{os.getpid()}").mkdir()
        with self.assertRaises(suite.SuiteError):
            suite.install_app_bundle(src, self.apps, copy_tree_plain)

    def test_legacy_workbench_removal_is_separate_and_explicit(self):
        legacy = self.make_app(self.apps, "legacy")
        legacy_path = self.apps / suite.LEGACY_APP_BUNDLE_NAME
        legacy.rename(legacy_path)
        keep = self.apps / "Other.app"
        keep.mkdir()
        self.assertIsNone(suite.remove_legacy_workbench(self.root / "empty-dir-that-does-not-exist"))
        self.assertTrue(legacy_path.exists())
        removed = suite.remove_legacy_workbench(self.apps)
        self.assertEqual(removed, legacy_path)
        self.assertFalse(legacy_path.exists())
        self.assertTrue(keep.exists())
        self.assertIsNone(suite.remove_legacy_workbench(self.apps))

    def test_legacy_symlink_removes_link_only(self):
        target = self.root / "real"
        target.mkdir()
        (target / "f").write_text("x")
        (self.apps / suite.LEGACY_APP_BUNDLE_NAME).symlink_to(target)
        suite.remove_legacy_workbench(self.apps)
        self.assertTrue((target / "f").exists())
        self.assertFalse((self.apps / suite.LEGACY_APP_BUNDLE_NAME).is_symlink())

    def test_atomic_symlink_create_and_swap(self):
        a = self.root / "a"
        b = self.root / "b"
        a.write_text("a")
        b.write_text("b")
        link = self.bin / "mars"
        suite.atomic_symlink(link, a)
        self.assertEqual(os.readlink(link), str(a))
        suite.atomic_symlink(link, b)
        self.assertEqual(os.readlink(link), str(b))
        self.assertEqual([p.name for p in self.bin.iterdir()], ["mars"])

    def test_atomic_symlink_refuses_regular_file_and_directory(self):
        target = self.root / "t"
        target.write_text("t")
        self.bin.mkdir(parents=True)
        (self.bin / "mars").write_text("user binary")
        with self.assertRaises(suite.SuiteError):
            suite.atomic_symlink(self.bin / "mars", target)
        self.assertEqual((self.bin / "mars").read_text(), "user binary")
        (self.bin / "mars").unlink()
        (self.bin / "mars").mkdir()
        with self.assertRaises(suite.SuiteError):
            suite.atomic_symlink(self.bin / "mars", target)

    def run_install(self, *, remove_legacy=False, triple=None, skip_build=True, replace_existing_cli=False):
        triple = triple or suite.host_macos_triple()
        (self.root / "repo").mkdir(exist_ok=True)
        repo = self.root / "repo"
        write_cargo(repo)
        built_parent = suite.bundle_root(repo, triple) / "macos"
        built_parent.mkdir(parents=True, exist_ok=True)
        if not (built_parent / suite.APP_BUNDLE_NAME).exists():
            self.make_app(built_parent, "built")
        with mock.patch.object(suite.sys, "platform", "darwin"):
            return suite.install_macos(
                repo,
                triple=triple,
                applications_dir=self.apps,
                bin_dir=self.bin,
                mars_bin=None,
                skip_build=skip_build,
                remove_legacy=remove_legacy,
                replace_existing_cli=replace_existing_cli,
                copytree=copy_tree_plain,
            )

    def test_atomic_symlink_replaces_regular_file_only_when_opted_in_and_can_roll_back(self):
        target = self.root / "t"
        target.write_text("t")
        self.bin.mkdir(parents=True)
        link = self.bin / "mars"
        link.write_text("cargo binary")
        with self.assertRaises(suite.SuiteError) as ctx:
            suite.atomic_symlink(link, target)
        self.assertIn("--replace-existing-cli", str(ctx.exception))
        self.assertEqual(link.read_text(), "cargo binary")

        replacement = suite.atomic_symlink(link, target, replace_existing_file=True)
        self.assertEqual(os.readlink(link), str(target))
        replacement.rollback()
        self.assertFalse(link.is_symlink())
        self.assertEqual(link.read_text(), "cargo binary")
        self.assertEqual([p.name for p in self.bin.iterdir()], ["mars"])

        replacement = suite.atomic_symlink(link, target, replace_existing_file=True)
        replacement.commit()
        self.assertEqual(os.readlink(link), str(target))
        self.assertEqual([p.name for p in self.bin.iterdir()], ["mars"])

    def test_atomic_symlink_rollback_restores_previous_symlink_target(self):
        a = self.root / "a"
        b = self.root / "b"
        a.write_text("a")
        b.write_text("b")
        link = self.bin / "mars"
        suite.atomic_symlink(link, a)
        replacement = suite.atomic_symlink(link, b)
        self.assertEqual(os.readlink(link), str(b))
        replacement.rollback()
        self.assertEqual(os.readlink(link), str(a))
        fresh = self.bin / "fresh"
        suite.atomic_symlink(fresh, a).rollback()
        self.assertFalse(fresh.is_symlink())

    def test_atomic_symlink_never_replaces_directory_even_when_opted_in(self):
        target = self.root / "t"
        target.write_text("t")
        (self.bin / "mars").mkdir(parents=True)
        with self.assertRaises(suite.SuiteError):
            suite.atomic_symlink(self.bin / "mars", target, replace_existing_file=True)

    def test_install_macos_refuses_existing_standalone_cli_by_default(self):
        self.bin.mkdir(parents=True)
        (self.bin / "mars").write_text("cargo binary")
        with self.assertRaises(suite.SuiteError):
            self.run_install()
        self.assertEqual((self.bin / "mars").read_text(), "cargo binary")
        self.assertFalse((self.bin / "mars").is_symlink())
        self.assertFalse((self.apps / suite.APP_BUNDLE_NAME).exists(), "app install must roll back")

    def test_install_macos_replace_existing_cli_swaps_in_symlink(self):
        self.bin.mkdir(parents=True)
        (self.bin / "mars").write_text("cargo binary")
        summary = self.run_install(replace_existing_cli=True)
        installed = self.apps / suite.APP_BUNDLE_NAME / "Contents" / "MacOS" / "mars"
        self.assertEqual(os.readlink(self.bin / "mars"), str(installed))
        self.assertEqual(summary["symlink_target"], str(installed))
        self.assertEqual([p.name for p in self.bin.iterdir()], ["mars"])

    def test_install_macos_failed_post_check_restores_previous_cli_and_app(self):
        old = self.make_app(self.apps, "v1")
        self.bin.mkdir(parents=True)
        link = self.bin / "mars"
        link.write_text("cargo binary")
        real = suite.run_mars_version

        def fail_through_link(binary, expected):
            if Path(binary) == link:
                raise suite.SuiteError("post-install mars --version failed")
            return real(binary, expected)

        with mock.patch.object(suite, "run_mars_version", side_effect=fail_through_link):
            with self.assertRaises(suite.SuiteError):
                self.run_install(replace_existing_cli=True)
        self.assertFalse(link.is_symlink())
        self.assertEqual(link.read_text(), "cargo binary")
        self.assertEqual((old / "Contents" / "marker").read_text(), "v1")
        self.assertEqual([p.name for p in self.bin.iterdir()], ["mars"])

        previous = self.root / "previous-mars"
        write_fake_mars(previous)
        link.unlink()
        os.symlink(previous, link)
        with mock.patch.object(suite, "run_mars_version", side_effect=fail_through_link):
            with self.assertRaises(suite.SuiteError):
                self.run_install()
        self.assertEqual(os.readlink(link), str(previous))

    def test_replace_existing_cli_flag_is_parsed(self):
        parser = suite.build_parser()
        self.assertFalse(parser.parse_args(["install-macos"]).replace_existing_cli)
        self.assertTrue(parser.parse_args(["install-macos", "--replace-existing-cli"]).replace_existing_cli)

    def test_install_macos_end_to_end_in_tempdir(self):
        summary = self.run_install()
        link = self.bin / "mars"
        installed = self.apps / suite.APP_BUNDLE_NAME / "Contents" / "MacOS" / "mars"
        self.assertEqual(os.readlink(link), str(installed))
        self.assertEqual(summary["version"], VERSION)
        self.assertEqual(summary["version_output"][0], f"mars {VERSION}")
        self.assertIsNone(summary["removed_legacy_workbench"])
        self.assertEqual(sorted(p.name for p in self.apps.iterdir()), [suite.APP_BUNDLE_NAME])

    def test_install_macos_keeps_legacy_unless_requested(self):
        legacy = self.apps / suite.LEGACY_APP_BUNDLE_NAME
        legacy.mkdir()
        self.run_install()
        self.assertTrue(legacy.exists())
        summary = self.run_install(remove_legacy=True)
        self.assertFalse(legacy.exists())
        self.assertEqual(summary["removed_legacy_workbench"], str(legacy))

    def test_install_macos_bad_bundled_cli_leaves_existing_install(self):
        old = self.make_app(self.apps, "v1")
        triple = suite.host_macos_triple()
        (self.root / "repo").mkdir()
        repo = self.root / "repo"
        write_cargo(repo)
        built_parent = suite.bundle_root(repo, triple) / "macos"
        built_parent.mkdir(parents=True)
        self.make_app(built_parent, "bad", version_line="mars 0.0.1")
        with mock.patch.object(suite.sys, "platform", "darwin"):
            with self.assertRaises(suite.SuiteError):
                suite.install_macos(
                    repo,
                    triple=triple,
                    applications_dir=self.apps,
                    bin_dir=self.bin,
                    mars_bin=None,
                    skip_build=True,
                    remove_legacy=False,
                    copytree=copy_tree_plain,
                )
        self.assertEqual((old / "Contents" / "marker").read_text(), "v1")
        self.assertFalse((self.bin / "mars").exists())

    def test_install_macos_rejects_wrong_platform_target_and_missing_app(self):
        repo = self.root / "repo"
        repo.mkdir()
        write_cargo(repo)
        common = dict(applications_dir=self.apps, bin_dir=self.bin, mars_bin=None, skip_build=True, remove_legacy=False)
        with mock.patch.object(suite.sys, "platform", "linux"):
            with self.assertRaises(suite.SuiteError):
                suite.install_macos(repo, triple="aarch64-apple-darwin", **common)
        with mock.patch.object(suite.sys, "platform", "darwin"):
            with self.assertRaises(suite.SuiteError):
                suite.install_macos(repo, triple="x86_64-unknown-linux-gnu", **common)
            with self.assertRaises(suite.SuiteError):
                suite.install_macos(repo, triple=suite.host_macos_triple(), **common)


class CliRealRepoSmoke(unittest.TestCase):
    def test_help_exits_zero(self):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), "--help"], capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("stage-cli", "build", "install-macos"):
            self.assertIn(command, result.stdout)

    def test_print_version_matches_cargo(self):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), "print-version"], capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), suite.read_package_version(ROOT / "crates" / "mars" / "Cargo.toml"))

    @unittest.skipUnless(POSIX, "executable bit is POSIX-only")
    def test_script_is_executable(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK))


if __name__ == "__main__":
    unittest.main()
