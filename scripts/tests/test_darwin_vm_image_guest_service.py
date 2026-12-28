"""Static regression checks for the Phase 5v-e guest units in image.nix."""

import pathlib
import re
import shutil
import subprocess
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

    def test_agent_unit_is_ordered_fail_closed_and_enabled(self) -> None:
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
        self.assertIn(
            '"$rootfs_dir/etc/systemd/system/multi-user.target.wants/mars-guest-agent.service"',
            self.text,
        )
        self.assertIn(f'chmod 0444 "{UNIT_DIR}/mars-guest-agent.service"', self.text)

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
        self.assertIn('[ "$sectors" -gt 2048 ]', script)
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


if __name__ == "__main__":
    unittest.main()
