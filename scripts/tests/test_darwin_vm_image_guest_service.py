"""Static regression checks for the Phase 5v-e guest units in image.nix."""

import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IMAGE_NIX = REPO_ROOT / "packaging" / "darwin-vm" / "image.nix"
SEED_RS = REPO_ROOT / "src" / "darwin_vm" / "seed.rs"
UNIT_DIR = "$rootfs_dir/etc/systemd/system"
SEED_SCRIPT = "$rootfs_dir/usr/libexec/mars/stage-seed-disk"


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
        self.assertIn('[ "$bytes" -gt 1048576 ]', script)
        self.assertIn('[ "$read_only" = 1 ] || continue', script)
        self.assertNotIn("/dev/vdb", script)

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
    LIMIT = 1024 * 1024

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        self.sys_block = root / "sys-block"
        self.dev = root / "dev"
        self.run_dir = root / "run-mars"
        for directory in (self.sys_block, self.dev, self.run_dir):
            directory.mkdir()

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
        script = script.replace(pinned, f"export PATH={shlex.quote(os.environ['PATH'])}\n")
        self.assertNotIn("pkgs.", script)
        self.script = root / "stage-seed-disk"
        self.script.write_text(script, encoding="utf-8")

    def _disk(self, name: str, content: bytes, read_only: bool = True) -> None:
        (self.sys_block / name).mkdir()
        (self.sys_block / name / "ro").write_text("1\n" if read_only else "0\n")
        (self.dev / name).write_bytes(content)

    def _seed(self, size: int = 4096) -> bytes:
        return self.MAGIC + b"\x5a" * (size - len(self.MAGIC))

    def _run(self) -> subprocess.CompletedProcess:
        env = dict(
            os.environ,
            MARS_SEED_SYS_BLOCK=str(self.sys_block),
            MARS_SEED_DEV_ROOT=str(self.dev),
            MARS_SEED_RUN_DIR=str(self.run_dir),
        )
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

    def _assert_nothing_published(self, error: str = "") -> None:
        result = self._run()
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

    def test_exact_limit_succeeds(self) -> None:
        self._disk("vdb", self._seed(self.LIMIT))
        self._assert_published(self._seed(self.LIMIT))

    def test_oversized_candidate_fails_closed(self) -> None:
        for size in (self.LIMIT + 1, self.LIMIT + 512):
            with self.subTest(size=size):
                if not (self.sys_block / "vdb").exists():
                    self._disk("vdb", self._seed(size))
                (self.dev / "vdb").write_bytes(self._seed(size))
                self._assert_nothing_published("exceeds 1 MiB")


if __name__ == "__main__":
    unittest.main()
