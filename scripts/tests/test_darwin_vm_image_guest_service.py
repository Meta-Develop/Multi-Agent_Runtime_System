"""Regression checks for the Phase 5v-e guest units in image.nix."""

import errno
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IMAGE_NIX = REPO_ROOT / "packaging" / "darwin-vm" / "image.nix"
SEED_RS = REPO_ROOT / "crates" / "mars" / "src" / "darwin_vm" / "seed.rs"
CLI_RS = REPO_ROOT / "crates" / "mars" / "src" / "cli.rs"
GUEST_CLI_RS = REPO_ROOT / "crates" / "mars" / "src" / "cli" / "darwin_vm_guest.rs"
UNIT_DIR = "$rootfs_dir/etc/systemd/system"
SEED_SOURCE = IMAGE_NIX.with_name("stage_seed_disk.c")
# systemd caps a unit's credentials at 1 MiB and counts the credential name:
# 1044480 (255 * 4096) + len("mars-seed") == 1044489 <= 1048576.
SYSTEMD_CREDENTIAL_LIMIT = 1024 * 1024
STAGED_SEED_LIMIT = 255 * 4096


class DarwinVmImageGuestServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = IMAGE_NIX.read_text(encoding="utf-8")

    def _heredoc(self, target: str) -> str:
        match = re.search(
            rf'cat > "{re.escape(target)}" <<\'EOF\'\n(.*?)\n\s*EOF\n',
            self.text,
            re.DOTALL,
        )
        self.assertIsNotNone(match, f"missing heredoc for {target}")
        return textwrap.dedent(match.group(1))

    def _unit(self, name: str) -> list[str]:
        return self._heredoc(f"{UNIT_DIR}/{name}").splitlines()

    @unittest.skipIf(shutil.which("nix-instantiate") is None, "nix-instantiate not available")
    def test_image_nix_parses(self) -> None:
        subprocess.run(
            ["nix-instantiate", "--parse", str(IMAGE_NIX)], check=True, capture_output=True
        )

    def test_agent_unit_is_ordered_and_hardened(self) -> None:
        unit = self._unit("mars-guest-agent.service")
        for line in (
            "After=mars-guest-firewall.service mars-guest-preflight.service "
            "user@1000.service mars-guest-seed.service",
            "Requires=mars-guest-firewall.service mars-guest-preflight.service "
            "mars-guest-seed.service",
            "Wants=user@1000.service",
            "ConditionPathExists=/run/mars/seed.img",
            "Type=exec",
            "User=mars",
            "Group=mars",
            "Environment=XDG_RUNTIME_DIR=/run/user/1000",
            "LoadCredential=mars-seed:/run/mars/seed.img",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "RestrictAddressFamilies=AF_UNIX AF_VSOCK",
            "SystemCallFilter=@system-service",
            "ExecStart=/usr/bin/mars darwin-vm-guest --seed-disk %d/mars-seed",
        ):
            self.assertIn(line, unit)
        self.assertIn(f'chmod 0444 "{UNIT_DIR}/mars-guest-agent.service"', self.text)

    def test_agent_unit_is_enabled_without_temporary_gate(self) -> None:
        link = f"{UNIT_DIR}/multi-user.target.wants/mars-guest-agent.service"
        self.assertIn(
            f"ln -s /etc/systemd/system/mars-guest-agent.service \\\n"
            f'      "{link}"',
            self.text,
        )
        # The symlink is also listed in the rootfs prerequisite loop.
        self.assertIn(f'      "{link}" \\\n', self.text)
        unit = self._unit("mars-guest-agent.service")
        self.assertIn("WantedBy=multi-user.target", unit)
        self.assertNotIn("RefuseManualStart=yes", unit)
        self.assertNotIn(
            "AssertPathExists=/etc/mars/darwin-vm-guest-entrypoint-enabled", unit
        )

    def test_enabled_agent_unit_has_registered_cli_subcommand(self) -> None:
        cli_text = CLI_RS.read_text(encoding="utf-8")
        self.assertIn('name = "darwin-vm-guest"', cli_text)
        self.assertIn("DarwinVmGuest(DarwinVmGuestArgs)", cli_text)
        guest_cli_text = GUEST_CLI_RS.read_text(encoding="utf-8")
        self.assertRegex(
            guest_cli_text,
            r"#\[arg\([^\]]*\blong\b[^\]]*\)\]\s*(?:pub(?:\([^)]*\))?\s+)?seed_disk:\s*PathBuf",
        )
        preflight = self._unit("mars-guest-preflight.service")
        self.assertNotIn("mars doctor", preflight)
        for line in (
            "AssertFileNotEmpty=/etc/mars/firewall.nft",
            "AssertFileNotEmpty=/etc/mars/firewall-policy.json",
            "ExecStart=/usr/bin/mars --version",
            "ExecStart=/usr/bin/mars darwin-vm-guest --help",
        ):
            self.assertIn(line, preflight)

    def test_seed_unit_is_enabled(self) -> None:
        self.assertIn(
            f"ln -s /etc/systemd/system/mars-guest-seed.service \\\n"
            f'      "{UNIT_DIR}/multi-user.target.wants/mars-guest-seed.service"',
            self.text,
        )
        self.assertIn("WantedBy=multi-user.target", self._unit("mars-guest-seed.service"))

    def test_seed_discovery_is_content_based_and_matches_rust_contract(self) -> None:
        unit = self._unit("mars-guest-seed.service")
        self.assertIn("Requires=mars-guest-firewall.service", unit)
        self.assertIn("After=mars-guest-firewall.service", unit)
        self.assertIn("DeviceAllow=block-virtblk r", unit)

        source = SEED_SOURCE.read_text(encoding="utf-8")
        rust = SEED_RS.read_text(encoding="utf-8")
        magic = re.search(r'SEED_IMAGE_MAGIC: &\[u8; 8\] = b"(\w{8})";', rust)
        self.assertIsNotNone(magic)
        self.assertIn(f'"{magic.group(1)}"', source)
        self.assertIn("DARWIN_VM_MAX_SEED_DISK_BYTES: u64 = 1024 * 1024;", rust)
        self.assertEqual(STAGED_SEED_LIMIT, 1044480)
        self.assertLessEqual(STAGED_SEED_LIMIT + len("mars-seed"), SYSTEMD_CREDENTIAL_LIMIT)
        self.assertIn(f"#define MAX_SEED_BYTES {STAGED_SEED_LIMIT}", source)
        self.assertNotIn("/dev/vdb", source)

    def test_seed_stager_is_static_and_reads_only_the_verified_fd(self) -> None:
        self.assertIn("staticCC = pkgs.pkgsStatic.stdenv.cc;", self.text)
        self.assertIn(
            "${staticCC}/bin/${staticCC.targetPrefix}cc -static -O2 -Wall -Wextra -Werror",
            self.text,
        )
        self.assertIn("${imageSrc}/packaging/darwin-vm/stage_seed_disk.c", self.text)
        self.assertIn('chmod 0555 "$rootfs_dir/usr/libexec/mars/stage-seed-disk"', self.text)
        unit = self._unit("mars-guest-seed.service")
        self.assertIn("ExecStart=/usr/libexec/mars/stage-seed-disk", unit)
        self.assertNotIn("MARS_SEED_", "\n".join(unit))
        source = SEED_SOURCE.read_text(encoding="utf-8")
        self.assertEqual(source.count("open(dev_path,"), 1)
        checks = (
            "open(dev_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)",
            "errno == ELOOP",
            "fstat(fd, &st)",
            "S_ISREG(st.st_mode)",
            "S_ISBLK(st.st_mode)",
            "major(st.st_rdev)",
            "minor(st.st_rdev)",
            'setting("MARS_SEED_SYS_DEV_BLOCK", "/sys/dev/block")',
            "read_up_to(fd, magic",
            "read_up_to(fd, seed",
            "open(run_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)",
            "openat(run_fd, tmp_name",
            "fsync(tmp_fd)",
            "close(tmp_fd)",
            'renameat(run_fd, tmp_name, run_fd, "seed.img")',
        )
        positions = [source.index(check) for check in checks]
        self.assertEqual(positions, sorted(positions))

    def test_vsock_kernel_features_are_mandatory(self) -> None:
        self.assertIn('("CONFIG_VSOCKETS", "vsock", True)', self.text)
        self.assertIn('("CONFIG_VIRTIO_VSOCKETS", "vmw_vsock_virtio_transport", True)', self.text)

    def test_firewall_default_deny_and_receipt_invariants_remain(self) -> None:
        ruleset = self._heredoc("$rootfs_dir/etc/mars/firewall.nft")
        for hook in ("input", "forward", "output"):
            self.assertIn(f"type filter hook {hook} priority 0; policy drop;", ruleset)
        self.assertNotIn("policy accept", ruleset)
        firewall = self._unit("mars-guest-firewall.service")
        self.assertIn("ExecStart=/usr/sbin/nft -f /etc/mars/firewall.nft", firewall)
        self.assertIn('receipt_path = out / "image-receipt.json"', self.text)
        self.assertIn('sort_keys=True, separators=(",", ":")', self.text)


@unittest.skipUnless(os.name == "posix", "seed discovery requires POSIX")
@unittest.skipUnless(shutil.which("cc"), "cc not available")
class DarwinVmSeedDiscoveryBehaviorTests(unittest.TestCase):
    """Compile the guest stager and exercise it against unprivileged fixtures."""

    MAGIC = b"MARSSEED"
    LIMIT = STAGED_SEED_LIMIT

    @classmethod
    def setUpClass(cls) -> None:
        build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(build.cleanup)
        cls.binary = pathlib.Path(build.name) / "stage-seed-disk"
        subprocess.run(
            ["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", cls.binary, SEED_SOURCE],
            check=True,
        )

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        self.sys_block = root / "sys-block"
        self.dev = root / "dev"
        self.run_dir = root / "run-mars"
        self.sys_dev_block = root / "sys-dev-block"
        self.numbers = root / "dev-numbers"
        for directory in (self.sys_block, self.dev, self.run_dir, self.sys_dev_block, self.numbers):
            directory.mkdir()

    def _disk(self, name: str, content: bytes, read_only: bool = True) -> None:
        (self.sys_block / name).mkdir()
        (self.sys_block / name / "ro").write_text("1\n" if read_only else "0\n")
        (self.dev / name).write_bytes(content)
        # virtio-blk style numbers: major 254 (0xfe), minor 16 per disk letter.
        minor = 16 * (ord(name[-1]) - ord("a"))
        (self.sys_block / name / "dev").write_text(f"254:{minor}\n")
        (self.sys_dev_block / f"254:{minor}").mkdir()
        (self.sys_dev_block / f"254:{minor}" / "ro").write_text("1\n" if read_only else "0\n")
        info = (self.dev / name).stat()
        mapping = self.numbers / f"{info.st_dev}:{info.st_ino}"
        mapping.mkdir()
        (mapping / "dev").write_text(f"254:{minor}\n")

    def _seed(self, size: int = 4096) -> bytes:
        return self.MAGIC + b"\x5a" * (size - len(self.MAGIC))

    def _env(self, allow_regular: bool = True) -> dict[str, str]:
        env = dict(
            os.environ,
            MARS_SEED_SYS_DEV_BLOCK=str(self.sys_dev_block),
            MARS_SEED_SYS_BLOCK=str(self.sys_block),
            MARS_SEED_DEV_ROOT=str(self.dev),
            MARS_SEED_TEST_RDEV_MAP=str(self.numbers),
            MARS_SEED_RUN_DIR=str(self.run_dir),
        )
        env.pop("MARS_SEED_ALLOW_REGULAR_FILES", None)
        if allow_regular:
            env["MARS_SEED_ALLOW_REGULAR_FILES"] = "1"
        return env

    def _run(self, allow_regular: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.binary],
            env=self._env(allow_regular),
            capture_output=True,
            text=True,
            timeout=5,
        )

    def _assert_published(self, expected: bytes) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(os.listdir(self.run_dir), ["seed.img"])
        seed = self.run_dir / "seed.img"
        self.assertEqual(seed.read_bytes(), expected)
        self.assertEqual(stat.S_IMODE(seed.stat().st_mode), 0o400)

    def _assert_nothing_published(self, error: str = "", allow_regular: bool = True) -> None:
        result = self._run(allow_regular)
        if error:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                result.stdout,
                "mars-guest-seed: no seed disk attached; guest agent stays inactive\n",
            )
        self.assertEqual(os.listdir(self.run_dir), [])

    def test_no_candidates_is_a_clean_noop(self) -> None:
        self._assert_nothing_published()

    def test_single_candidate_is_published_exactly_among_other_disks(self) -> None:
        self._disk("vdb", b"not a seed" * 100)
        self._disk("vdc", self._seed())
        self._disk("vdd", self.MAGIC[:-1])
        self._assert_published(self._seed())

    def test_two_candidates_fail_closed(self) -> None:
        self._disk("vdb", self._seed())
        self._disk("vdc", self._seed())
        self._assert_nothing_published("multiple seed disks")

    def test_writable_candidate_is_skipped(self) -> None:
        self._disk("vdb", self._seed(), read_only=False)
        self._assert_nothing_published()

    def test_unrelated_and_invalid_names_are_skipped(self) -> None:
        self._disk("sdb", self._seed())
        self._disk("vd..c", self._seed())
        self._assert_nothing_published()

    def test_root_disk_is_skipped(self) -> None:
        self._disk("vda", self._seed())
        self._assert_nothing_published()

    def test_exact_limit_fits_systemd_credential_accounting(self) -> None:
        self._disk("vdb", self._seed(self.LIMIT))
        self._assert_published(self._seed(self.LIMIT))
        staged = (self.run_dir / "seed.img").stat().st_size
        self.assertLessEqual(staged + len("mars-seed"), SYSTEMD_CREDENTIAL_LIMIT)

    def test_oversized_candidate_fails_closed(self) -> None:
        self._disk("vdb", self._seed())
        for size in (self.LIMIT + 1, SYSTEMD_CREDENTIAL_LIMIT, SYSTEMD_CREDENTIAL_LIMIT + 512):
            with self.subTest(size=size):
                (self.dev / "vdb").write_bytes(self._seed(size))
                self._assert_nothing_published("exceeds 1020 KiB")

    def test_staged_bytes_come_from_the_verified_descriptor(self) -> None:
        self._disk("vdb", self._seed())
        # Synchronize on the final read-only check, after open and fstat.
        ro = self.sys_dev_block / "254:16" / "ro"
        ro.unlink()
        os.mkfifo(ro)
        with subprocess.Popen([self.binary], env=self._env(), stderr=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        writer = os.open(ro, os.O_WRONLY | os.O_NONBLOCK)
                        break
                    except OSError as exc:
                        if (
                            exc.errno != errno.ENXIO
                            or proc.poll() is not None
                            or time.monotonic() >= deadline
                        ):
                            raise
                        time.sleep(0.01)
                with os.fdopen(writer, "wb") as stream:
                    node = self.dev / "vdb"
                    node.rename(self.dev / "original")
                    node.write_bytes(self.MAGIC + b"replacement")
                    stream.write(b"1\n")
                _, stderr = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, stderr)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.assertEqual((self.run_dir / "seed.img").read_bytes(), self._seed())

    def test_fifo_is_refused_without_waiting_for_a_writer(self) -> None:
        self._disk("vdb", self._seed())
        node = self.dev / "vdb"
        node.unlink()
        os.mkfifo(node)
        self._assert_nothing_published("not a regular file")
        self._assert_nothing_published("not a block device", allow_regular=False)

    def test_failed_rename_leaves_no_temporary_file(self) -> None:
        self._disk("vdb", self._seed())
        (self.run_dir / "seed.img").mkdir()
        result = self._run()
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot publish seed", result.stderr)
        self.assertEqual(os.listdir(self.run_dir), ["seed.img"])

    def test_symlinked_runtime_directory_is_refused(self) -> None:
        self._disk("vdb", self._seed())
        target = self.run_dir.with_name("target")
        self.run_dir.rename(target)
        self.run_dir.symlink_to(target)
        self._assert_nothing_published("cannot open runtime directory")

    def test_symlinked_device_node_fails_closed(self) -> None:
        self._disk("vdb", self._seed())
        target = self.dev / "elsewhere"
        (self.dev / "vdb").rename(target)
        (self.dev / "vdb").symlink_to(target)
        for allow_regular in (True, False):
            with self.subTest(allow_regular=allow_regular):
                self._assert_nothing_published("symlinked device refused", allow_regular)

    def test_regular_file_is_rejected_by_default(self) -> None:
        self._disk("vdb", self._seed())
        self._assert_nothing_published("is not a block device", allow_regular=False)

    def test_opened_device_number_mismatch_fails_closed(self) -> None:
        self._disk("vdb", self._seed())
        (self.sys_block / "vdb" / "dev").write_text("254:32\n")
        self._assert_nothing_published("does not match")

    def test_opened_device_writable_in_sys_dev_block_fails_closed(self) -> None:
        self._disk("vdb", self._seed())
        (self.sys_dev_block / "254:16" / "ro").write_text("0\n")
        self._assert_nothing_published("is not read-only")

    def test_missing_sys_dev_block_entry_fails_closed(self) -> None:
        self._disk("vdb", self._seed())
        (self.sys_dev_block / "254:16" / "ro").unlink()
        self._assert_nothing_published("is not read-only")


if __name__ == "__main__":
    unittest.main()
