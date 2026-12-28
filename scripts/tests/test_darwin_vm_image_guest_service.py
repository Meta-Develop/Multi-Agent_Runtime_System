"""Static regression checks for the Phase 5v-e guest units in image.nix."""

import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IMAGE_NIX = REPO_ROOT / "packaging" / "darwin-vm" / "image.nix"
SEED_RS = REPO_ROOT / "src" / "darwin_vm" / "seed.rs"
UNIT_DIR = "$rootfs_dir/etc/systemd/system"
SEED_SCRIPT = "$rootfs_dir/usr/libexec/mars/stage-seed-disk"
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

    def test_agent_unit_is_ordered_fail_closed_and_disabled(self) -> None:
        unit = self._unit("mars-guest-agent.service")
        for line in (
            "After=mars-guest-firewall.service mars-guest-preflight.service "
            "user@1000.service mars-guest-seed.service",
            "Requires=mars-guest-firewall.service mars-guest-preflight.service "
            "mars-guest-seed.service",
            "ConditionPathExists=/run/mars/seed.img",
            "LoadCredential=mars-seed:/run/mars/seed.img",
            "User=mars",
            "CapabilityBoundingSet=",
            "NoNewPrivileges=yes",
            "PrivateDevices=yes",
            "RestrictAddressFamilies=AF_UNIX AF_VSOCK",
        ):
            self.assertIn(line, unit)
        self.assertIn(f'chmod 0444 "{UNIT_DIR}/mars-guest-agent.service"', self.text)
        self.assertNotIn(f"{UNIT_DIR}/multi-user.target.wants/mars-guest-agent", self.text)
        for name in ("firewall", "preflight", "seed"):
            self.assertNotIn("mars-guest-agent", "\n".join(self._unit(f"mars-guest-{name}.service")))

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

        script = self._heredoc(SEED_SCRIPT)
        rust = SEED_RS.read_text(encoding="utf-8")
        magic = re.search(r'SEED_IMAGE_MAGIC: &\[u8; 8\] = b"(\w{8})";', rust)
        self.assertIsNotNone(magic)
        self.assertIn(magic.group(1).encode("ascii").hex(), script)
        self.assertIn("DARWIN_VM_MAX_SEED_DISK_BYTES: u64 = 1024 * 1024;", rust)
        self.assertEqual(STAGED_SEED_LIMIT, 1044480)
        self.assertLessEqual(STAGED_SEED_LIMIT + len("mars-seed"), SYSTEMD_CREDENTIAL_LIMIT)
        self.assertIn(f'[ "$bytes" -gt {STAGED_SEED_LIMIT} ]', script)
        self.assertIn('[ "$read_only" = 1 ] || continue', script)
        self.assertNotIn("/dev/vdb", script)

    def test_seed_script_verifies_device_and_never_follows_links(self) -> None:
        script = self._heredoc(SEED_SCRIPT)
        for check in (
            '[ ! -L "$dev" ]',
            '[ -b "$dev" ]',
            "[ -b /proc/self/fd/3 ]",
            "stat -c '%d:%i' \"$dev\"",
            "stat -L -c '%d:%i' /proc/self/fd/3",
            "stat -L -c '%t:%T' /proc/self/fd/3",
            '[ "$node_id" = "$fd_id" ]',
            '[ "$actual_dev" = "$(cat "$sys_dev/dev")" ]',
            '[ "$(cat "$sys_dev/ro")" = 1 ]',
            '[ "$(cat "$sys_dev_block/$actual_dev/ro")" = 1 ]',
        ):
            self.assertIn(check, script)
        # The node is opened exactly once; every read comes from that fd.
        self.assertEqual(script.count('< "$dev"'), 1)
        self.assertEqual(script.count('exec 3< "$dev"'), 1)
        self.assertNotIn('if="$dev"', script)
        probe = script.index("dd bs=1 count=8 <&3")
        copy = script.index('head -c 1044473 <&3 >> "$partial"')
        verify = re.search(r"^\s*verify_fd$", script, re.MULTILINE)
        self.assertIsNotNone(verify)
        self.assertLess(script.index('exec 3< "$dev"'), verify.start())
        self.assertLess(verify.start(), probe)
        self.assertLess(probe, copy)
        self.assertIn("MARS_SEED_SYS_DEV_BLOCK:-/sys/dev/block}", script)
        # The test-only waiver must never be set by any shipped unit.
        self.assertNotIn("MARS_SEED_", "\n".join(self._unit("mars-guest-seed.service")))

    @unittest.skipUnless(os.name == "posix", "POSIX shell syntax test requires a POSIX host")
    @unittest.skipIf(shutil.which("bash") is None, "bash not available")
    def test_seed_script_is_valid_shell(self) -> None:
        subprocess.run(
            ["bash", "--posix", "-n"],
            input=self._heredoc(SEED_SCRIPT),
            text=True,
            check=True,
            capture_output=True,
        )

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

    def test_guest_agent_unit_fails_closed_until_cli_entrypoint_exists(self) -> None:
        unit = self._unit("mars-guest-agent.service")
        self.assertIn("RefuseManualStart=yes", unit)
        self.assertIn("AssertPathExists=/etc/mars/darwin-vm-guest-entrypoint-enabled", unit)


@unittest.skipUnless(os.name == "posix", "POSIX shell behavioral tests require a POSIX host")
@unittest.skipIf(shutil.which("bash") is None, "bash not available")
class DarwinVmSeedDiscoveryBehaviorTests(unittest.TestCase):
    """Execute the exact stage-seed-disk script against fixture directories."""

    MAGIC = b"MARSSEED"
    LIMIT = STAGED_SEED_LIMIT

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        self.sys_block = root / "sys-block"
        self.dev = root / "dev"
        self.run_dir = root / "run-mars"
        self.sys_dev_block = root / "sys-dev-block"
        stub_bin = root / "bin"
        for directory in (self.sys_block, self.dev, self.run_dir, self.sys_dev_block, stub_bin):
            directory.mkdir()

        # Unprivileged fixtures have no device numbers, so stub `stat`. A path
        # is inspected without following links; /proc/self/fd/3 is answered by
        # fstat on the descriptor the stub really inherited, with that inode's
        # fixture major:minor. Optional hooks replace the node on disk before
        # the lstat (open-time race) or once fd 3 is being verified.
        self.swap_before_lstat = root / "swap-before-lstat"
        self.swap_after_verify = root / "swap-after-verify"
        self.numbers = root / "dev-numbers"
        self.numbers.write_text("")
        stub = stub_bin / "stat"
        stub.write_text(
            f"#!{sys.executable}\n"
            + textwrap.dedent(
                f"""\
                import os, sys

                def swap(marker):
                    if not os.path.exists(marker):
                        return
                    with open(marker) as handle:
                        node, replacement = handle.read().split()
                    os.rename(node, node + ".moved")
                    os.rename(replacement, node)
                    os.remove(marker)

                args = sys.argv[1:]
                if args[:2] == ["-c", "%d:%i"] and len(args) == 3:
                    swap({str(self.swap_before_lstat)!r})
                    info = os.lstat(args[2])
                    print(f"{{info.st_dev}}:{{info.st_ino}}")
                    sys.exit(0)
                assert args[:2] == ["-L", "-c"] and args[3:] == ["/proc/self/fd/3"], args
                info = os.fstat(3)
                if args[2] == "%d:%i":
                    print(f"{{info.st_dev}}:{{info.st_ino}}")
                    sys.exit(0)
                assert args[2] == "%t:%T", args
                swap({str(self.swap_after_verify)!r})
                with open({str(self.numbers)!r}) as handle:
                    for line in handle:
                        key, value = line.split()
                        if key == str(info.st_ino):
                            print(value)
                            sys.exit(0)
                sys.exit("unknown inode")
                """
            ),
            encoding="utf-8",
        )
        stub.chmod(0o755)

        match = re.search(
            rf'cat > "{re.escape(SEED_SCRIPT)}" <<\'EOF\'\n(.*?\n)\s*EOF\n',
            IMAGE_NIX.read_text(encoding="utf-8"),
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        # Apply only what Nix would: strip indentation, unescape ''${, and
        # resolve the coreutils store path to the host PATH.
        script = textwrap.dedent(match.group(1)).replace("''${", "${")
        pinned = "export PATH=${pkgs.coreutils}/bin\n"
        self.assertIn(pinned, script)
        path = f"{stub_bin}{os.pathsep}{os.environ['PATH']}"
        script = script.replace(pinned, f"export PATH={shlex.quote(path)}\n")
        self.assertNotIn("pkgs.", script)
        self.script = root / "stage-seed-disk"
        self.script.write_text(script, encoding="utf-8")

    def _disk(self, name: str, content: bytes, read_only: bool = True) -> None:
        (self.sys_block / name).mkdir()
        (self.sys_block / name / "ro").write_text("1\n" if read_only else "0\n")
        (self.dev / name).write_bytes(content)
        # virtio-blk style numbers: major 254 (0xfe), minor 16 per disk letter.
        minor = 16 * (ord(name[-1]) - ord("a"))
        (self.sys_block / name / "dev").write_text(f"254:{minor}\n")
        (self.sys_dev_block / f"254:{minor}").mkdir()
        (self.sys_dev_block / f"254:{minor}" / "ro").write_text("1\n" if read_only else "0\n")
        with self.numbers.open("a") as numbers:
            numbers.write(f"{(self.dev / name).stat().st_ino} fe:{minor:x}\n")

    def _seed(self, size: int = 4096) -> bytes:
        return self.MAGIC + b"\x5a" * (size - len(self.MAGIC))

    def _run(self, allow_regular: bool = True) -> subprocess.CompletedProcess:
        env = dict(
            os.environ,
            MARS_SEED_SYS_DEV_BLOCK=str(self.sys_dev_block),
            MARS_SEED_SYS_BLOCK=str(self.sys_block),
            MARS_SEED_DEV_ROOT=str(self.dev),
            MARS_SEED_RUN_DIR=str(self.run_dir),
        )
        env.pop("MARS_SEED_ALLOW_REGULAR_FILES", None)
        if allow_regular:
            env["MARS_SEED_ALLOW_REGULAR_FILES"] = "1"
        return subprocess.run(
            ["bash", "--posix", str(self.script)],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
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
        self.assertEqual(os.listdir(self.run_dir), [])

    def test_no_candidates_is_a_clean_noop(self) -> None:
        self._assert_nothing_published()

    def test_single_candidate_is_published_exactly_among_other_disks(self) -> None:
        self._disk("vdb", b"not a seed" * 100)
        self._disk("vdc", self._seed())
        self._disk("vdd", b"")
        self._assert_published(self._seed())

    def test_two_candidates_fail_closed(self) -> None:
        self._disk("vdb", self._seed())
        self._disk("vdc", self._seed())
        self._assert_nothing_published("multiple seed disks")

    def test_writable_candidate_is_skipped(self) -> None:
        self._disk("vdb", self._seed(), read_only=False)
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

    def _arm_swap(self, marker: pathlib.Path, symlink: bool) -> None:
        """Make the stat stub replace vdb with different seed bytes."""
        other = self.dev / "other"
        other.write_bytes(self.MAGIC + b"\x11" * 100)
        replacement = other
        if symlink:
            replacement = self.dev / "link"
            replacement.symlink_to(other)
        marker.write_text(f"{self.dev / 'vdb'} {replacement}\n")

    def test_descriptor_and_node_identity_mismatch_fails_closed(self) -> None:
        self._disk("vdb", self._seed())
        self._arm_swap(self.swap_before_lstat, symlink=False)
        self._assert_nothing_published("does not match device node")
        self.assertFalse(self.swap_before_lstat.exists())

    def test_symlink_race_at_open_time_fails_closed(self) -> None:
        self._disk("vdb", self._seed())
        self._arm_swap(self.swap_before_lstat, symlink=True)
        self._assert_nothing_published("does not match device node")
        self.assertFalse(self.swap_before_lstat.exists())

    def test_staged_bytes_come_from_the_verified_descriptor(self) -> None:
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                self.setUp()
                self._disk("vdb", self._seed())
                self._arm_swap(self.swap_after_verify, symlink)
                self._assert_published(self._seed())
                self.assertFalse(self.swap_after_verify.exists())
                self.assertNotEqual((self.dev / "vdb").read_bytes(), self._seed())

    def test_symlinked_device_node_fails_closed(self) -> None:
        self._disk("vdb", self._seed())
        target = self.dev / "elsewhere"
        (self.dev / "vdb").rename(target)
        (self.dev / "vdb").symlink_to(target)
        for allow_regular in (True, False):
            with self.subTest(allow_regular=allow_regular):
                self._assert_nothing_published("is a symlink", allow_regular)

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
