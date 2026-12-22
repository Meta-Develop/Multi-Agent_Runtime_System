import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SIGN_SCRIPT = REPO_ROOT / "scripts" / "darwin-vm" / "sign-darwin-vm-manifest.sh"
IMAGE_NIX = REPO_ROOT / "packaging" / "darwin-vm" / "image.nix"
HELPER_SWIFT = REPO_ROOT / "packaging" / "darwin-vm" / "Helper.swift"


def _canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class DarwinVmReleaseToolsTests(unittest.TestCase):
    def test_darwin_vm_image_nix_pins_reproducible_ext4_parameters(self) -> None:
        text = IMAGE_NIX.read_text(encoding="utf-8")
        self.assertIn("E2FSPROGS_FAKE_TIME=1", text)
        self.assertIn("SOURCE_DATE_EPOCH=1", text)
        self.assertIn("hash_seed=$rootfs_hash_seed", text)
        self.assertIn("root_owner=0:0", text)
        self.assertIn("lazy_itable_init=0", text)
        self.assertIn("lazy_journal_init=0", text)
        self.assertIn('-U "$rootfs_uuid"', text)
        self.assertIn("debugfs -w -f", text)
        self.assertIn("osd2.linux2.l_i_uid_high 0", text)
        self.assertIn("osd2.linux2.l_i_gid_high 0", text)

    def test_darwin_vm_phase5vc_5vd_firewall_services_and_helper_contracts(self) -> None:
        nix_text = IMAGE_NIX.read_text(encoding="utf-8")
        for token in (
            "pkgs.nftables",
            "CONFIG_NF_TABLES",
            "CONFIG_NF_CONNTRACK",
            "CONFIG_NFT_CT",
            "/usr/sbin/nft",
            "/etc/mars/firewall.nft",
            "/etc/mars/firewall-policy.json",
            "printf '%s'",
            "mars-guest-firewall.service",
            "mars-guest-preflight.service",
            "CapabilityBoundingSet=CAP_NET_ADMIN",
            "ProtectKernelModules=yes",
            "RestrictAddressFamilies=AF_UNIX AF_VSOCK",
            '"firewall_source_sha256"',
            '"firewall_policy_sha256"',
            "10.0.0.0/8",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "::ffff:0:0/96",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ):
            self.assertIn(token, nix_text, f"missing Phase 5v-c/5v-d token {token} in image.nix")

        swift_text = HELPER_SWIFT.read_text(encoding="utf-8")
        for token in (
            "let seed_disk: AttachmentInput?",
            "let max_freeze_secs: UInt64?",
            "let teardown_class: String?",
            "let seed_disk_attached: Bool",
            '"normal_exit"',
            '"operator_cancellation"',
            '"runtime_timeout"',
            '"guest_crash"',
            '"helper_lost"',
            '"freeze_abandoned"',
            '"freeze_failed"',
            "case .pausing, .resuming, .stopping, .starting:",
            "guard vm.canStop else",
            "SIGUSR1",
            "SIGUSR2",
            "vm.pause",
            "vm.resume",
        ):
            self.assertIn(
                token, swift_text, f"missing Phase 5v-c/5v-d token {token} in Helper.swift"
            )

    @unittest.skipIf(os.name != "posix", "POSIX descriptor checks require Unix")
    @unittest.skipIf(
        shutil.which("mkfs.ext4") is None or shutil.which("debugfs") is None,
        "mkfs.ext4 or debugfs not available on host",
    )
    def test_mkfs_ext4_with_pinned_flags_is_byte_identical_across_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            fs_uuid = "11111111-2222-8333-8444-555555555555"
            seed_uuid = "66666666-7777-8888-8999-aaaaaaaaaaaa"
            digests = []
            for idx in range(2):
                stage = root / f"stage-{idx}"
                (stage / "etc").mkdir(parents=True)
                (stage / "etc" / "hello.txt").write_bytes(b"mars-reproducible-ext4\n")
                os.chmod(stage / "etc" / "hello.txt", 0o644)
                for p in [stage, stage / "etc", stage / "etc" / "hello.txt"]:
                    os.utime(p, (1, 1))
                img = root / f"rootfs-{idx}.ext4"
                with img.open("wb") as f:
                    f.truncate(2 * 1024 * 1024)
                env = os.environ.copy()
                env["TZ"] = "UTC"
                env["SOURCE_DATE_EPOCH"] = "1"
                env["E2FSPROGS_FAKE_TIME"] = "1"
                subprocess.run(
                    [
                        "mkfs.ext4",
                        "-q",
                        "-F",
                        "-d",
                        str(stage),
                        "-L",
                        "mars-vm-root",
                        "-U",
                        fs_uuid,
                        "-E",
                        f"hash_seed={seed_uuid},root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0",
                        "-m",
                        "0",
                        "-O",
                        "^has_journal",
                        str(img),
                    ],
                    env=env,
                    check=True,
                )
                # Simulate a different high-UID builder (e.g., Nix auto-allocate-uids) on run 1.
                if idx == 1:
                    subprocess.run(
                        [
                            "debugfs",
                            "-w",
                            "-R",
                            "set_inode_field /etc/hello.txt uid 900000001",
                            str(img),
                        ],
                        env=env,
                        capture_output=True,
                        check=True,
                    )
                cmds = root / f"norm-{idx}.debugfs"
                cmds.write_text(
                    "\n".join(
                        f'set_inode_field "{p}" {field} 0'
                        for p in ("/", "/lost+found", "/etc", "/etc/hello.txt")
                        for field in (
                            "uid",
                            "gid",
                            "osd2.linux2.l_i_uid_high",
                            "osd2.linux2.l_i_gid_high",
                        )
                    )
                    + "\n",
                    encoding="utf-8",
                )
                subprocess.run(
                    ["debugfs", "-w", "-f", str(cmds), str(img)],
                    env=env,
                    capture_output=True,
                    check=True,
                )
                digests.append(_sha256_bytes(img.read_bytes()))
            self.assertEqual(digests[0], digests[1])

    def _create_generation_fixture(self, base: pathlib.Path) -> tuple[pathlib.Path, str, pathlib.Path]:
        install_root = base / "install-root"
        install_root.mkdir(mode=0o755)
        generations = install_root / "generations"
        generations.mkdir(mode=0o755)

        host_bytes = b"fake-host-mars-binary\n"
        helper_bytes = b"fake-helper-binary\n"
        kernel_bytes = b"fake-kernel-image\n"
        initrd_bytes = b"fake-initrd-image\n"
        rootfs_bytes = b"fake-rootfs-ext4\n"

        manifest = {
            "schema_version": 1,
            "architecture": "aarch64",
            "package_version": "0.3.0",
            "source_revision": "a" * 40,
            "source_state": "clean",
            "flake_lock_sha256": "1" * 64,
            "cargo_lock_sha256": "2" * 64,
            "toolchain": {
                "rust_version": "1.94.1",
                "xcode_version": "16.0",
                "macos_sdk_version": "15.0",
                "swift_version": "6.0",
            },
            "host_mars": {
                "relative_path": "bin/mars",
                "sha256": _sha256_bytes(host_bytes),
                "size_bytes": len(host_bytes),
            },
            "helper": {
                "relative_path": "libexec/mars-darwin-vm",
                "sha256": _sha256_bytes(helper_bytes),
                "size_bytes": len(helper_bytes),
                "source_sha256": "3" * 64,
                "entitlements_sha256": "4" * 64,
                "min_macos_version": "12.0",
                "signing_mode": "ad_hoc",
                "cdhash_hex": "5" * 40,
                "virtualization_entitlement": True,
            },
            "guest_image": {
                "nix_system": "aarch64-linux",
                "kernel": {
                    "relative_path": "guest/Image",
                    "sha256": _sha256_bytes(kernel_bytes),
                    "size_bytes": len(kernel_bytes),
                },
                "initrd": {
                    "relative_path": "guest/initrd.img",
                    "sha256": _sha256_bytes(initrd_bytes),
                    "size_bytes": len(initrd_bytes),
                },
                "rootfs": {
                    "relative_path": "guest/rootfs.ext4",
                    "encoded_sha256": _sha256_bytes(rootfs_bytes),
                    "encoded_bytes": len(rootfs_bytes),
                    "expanded_sha256": _sha256_bytes(rootfs_bytes),
                    "expanded_bytes": len(rootfs_bytes),
                    "filesystem": "ext4",
                    "read_only": True,
                },
                "guest_mars_sha256": "6" * 64,
                "guest_source_manifest_sha256": "7" * 64,
                "nix_closure_sha256": "8" * 64,
                "kernel_config_sha256": "9" * 64,
                "executable_inventory": [
                    {
                        "relative_path": "usr/bin/mars",
                        "sha256": "a" * 64,
                        "size_bytes": 123,
                    }
                ],
                "license_provenance_sha256": "b" * 64,
                "builder_receipt_sha256": "c" * 64,
            },
        }
        manifest_bytes = _canonical(manifest)
        manifest_sha = _sha256_bytes(manifest_bytes)

        gen_dir = generations / manifest_sha
        for sub in ("bin", "libexec", "guest"):
            (gen_dir / sub).mkdir(parents=True, mode=0o755)
        (gen_dir / "bin" / "mars").write_bytes(host_bytes)
        (gen_dir / "libexec" / "mars-darwin-vm").write_bytes(helper_bytes)
        (gen_dir / "guest" / "Image").write_bytes(kernel_bytes)
        (gen_dir / "guest" / "initrd.img").write_bytes(initrd_bytes)
        (gen_dir / "guest" / "rootfs.ext4").write_bytes(rootfs_bytes)
        (gen_dir / "darwin-vm-manifest.unsigned.json").write_bytes(manifest_bytes + b"\n")
        (gen_dir / "manifest.sha256").write_text(f"{manifest_sha}\n", encoding="utf-8")

        # RFC 8032 test vector 1 seed (deterministic for unit testing).
        key_file = base / "manifest-signing.seed"
        key_file.write_text(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60\n",
            encoding="ascii",
        )
        os.chmod(key_file, 0o600)
        return install_root, manifest_sha, key_file

    @unittest.skipIf(os.name != "posix", "POSIX descriptor checks require Unix")
    def test_sign_darwin_vm_manifest_signs_verifies_and_publishes_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp).resolve()
            os.chmod(base, 0o755)
            install_root, manifest_sha, key_file = self._create_generation_fixture(base)
            trust_out = base / "manifest-trust-root.json"

            # Reject overly permissive key file mode (0644) fail-closed.
            os.chmod(key_file, 0o644)
            bad_mode = subprocess.run(
                [
                    "bash",
                    str(SIGN_SCRIPT),
                    "--install-root",
                    str(install_root),
                    "--generation",
                    manifest_sha,
                    "--key-id",
                    "manifest-test-v1",
                    "--signing-key-file",
                    str(key_file),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_mode.returncode, 0)
            self.assertIn("owner-only", bad_mode.stderr)
            os.chmod(key_file, 0o600)

            # Planted hashlib.py in CWD + PYTHONPATH + PYTHON_BIN override must all be ignored (-I).
            poison_cwd = base / "poison-cwd"
            poison_cwd.mkdir(mode=0o755)
            (poison_cwd / "hashlib.py").write_text(
                'raise RuntimeError("poison hashlib imported!")\n',
                encoding="utf-8",
            )
            poison_env = os.environ.copy()
            poison_env["PYTHONPATH"] = str(poison_cwd)
            poison_env["PYTHON_BIN"] = "/nonexistent/evil-python"

            # Sign and atomically publish current-generation selector.
            ok = subprocess.run(
                [
                    "bash",
                    str(SIGN_SCRIPT),
                    "--install-root",
                    str(install_root),
                    "--generation",
                    manifest_sha,
                    "--key-id",
                    "manifest-test-v1",
                    "--signing-key-file",
                    str(key_file),
                    "--publish-current-generation",
                    "--emit-trust-root",
                    str(trust_out),
                ],
                cwd=str(poison_cwd),
                env=poison_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn(f"manifest_sha256={manifest_sha}", ok.stdout)
            # RFC 8032 test vector 1 public key for seed 9d61b19d...
            expected_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            self.assertIn(f"public_key_hex={expected_pub}", ok.stdout)

            trust_doc = json.loads(trust_out.read_text(encoding="utf-8"))
            self.assertEqual(trust_doc["key_id"], "manifest-test-v1")
            self.assertEqual(trust_doc["purpose"], "release_manifest")
            self.assertEqual(trust_doc["public_key_hex"], expected_pub)

            signed_path = install_root / "generations" / manifest_sha / "darwin-vm-manifest.json"
            signed = json.loads(signed_path.read_text(encoding="utf-8"))
            self.assertEqual(signed["signature"]["algorithm"], "ed25519")
            self.assertEqual(signed["signature"]["key_id"], "manifest-test-v1")
            self.assertEqual(len(signed["signature"]["signature_hex"]), 128)

            selector = (install_root / "current-generation").read_text(encoding="ascii").strip()
            self.assertEqual(selector, manifest_sha)
            self.assertEqual(stat.S_IMODE(signed_path.stat().st_mode), 0o644)

            # Re-signing without --allow-replace must fail closed.
            dup = subprocess.run(
                [
                    "bash",
                    str(SIGN_SCRIPT),
                    "--install-root",
                    str(install_root),
                    "--generation",
                    manifest_sha,
                    "--key-id",
                    "manifest-test-v1",
                    "--signing-key-file",
                    str(key_file),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(dup.returncode, 0)
            self.assertIn("already exists", dup.stderr)

            # Tampering with an artifact before re-signing fails closed.
            (install_root / "generations" / manifest_sha / "guest" / "rootfs.ext4").write_bytes(
                b"tampered-rootfs!\n"
            )
            tampered = subprocess.run(
                [
                    "bash",
                    str(SIGN_SCRIPT),
                    "--install-root",
                    str(install_root),
                    "--generation",
                    manifest_sha,
                    "--key-id",
                    "manifest-test-v1",
                    "--signing-key-file",
                    str(key_file),
                    "--allow-replace",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(tampered.returncode, 0)
            self.assertIn("mismatch", tampered.stderr)

            # Unknown keys and explicit null optional fields are rejected before signing so
            # Python canonical bytes never diverge from Rust struct re-serialization.
            for label, mutator in [
                ("unknown_key", lambda m: m.__setitem__("unexpected_field", 1)),
                ("explicit_null", lambda m: m["helper"].__setitem__("team_id", None)),
            ]:
                bad_base = base / f"bad-{label}"
                bad_base.mkdir(mode=0o755)
                b_root, b_sha, b_key = self._create_generation_fixture(bad_base)
                u_path = b_root / "generations" / b_sha / "darwin-vm-manifest.unsigned.json"
                doc = json.loads(u_path.read_text(encoding="utf-8"))
                mutator(doc)
                new_bytes = _canonical(doc)
                new_sha = _sha256_bytes(new_bytes)
                new_gen = b_root / "generations" / new_sha
                (b_root / "generations" / b_sha).rename(new_gen)
                (new_gen / "darwin-vm-manifest.unsigned.json").write_bytes(new_bytes + b"\n")
                (new_gen / "manifest.sha256").write_text(f"{new_sha}\n", encoding="utf-8")
                res = subprocess.run(
                    [
                        "bash",
                        str(SIGN_SCRIPT),
                        "--install-root",
                        str(b_root),
                        "--generation",
                        new_sha,
                        "--key-id",
                        "manifest-test-v1",
                        "--signing-key-file",
                        str(b_key),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, label)


if __name__ == "__main__":
    unittest.main()
