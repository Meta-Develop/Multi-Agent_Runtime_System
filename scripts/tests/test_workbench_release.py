import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci" / "verify_workbench_release.py"

sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))
import verify_workbench_release as vwr  # noqa: E402


def _create_minimal_repo_fixture(root: pathlib.Path, version: str = "0.1.0") -> None:
    """Build an isolated minimal repo tree satisfying all verify_workbench_release checks."""
    am = root / "apps" / "desktop"
    core = root / "crates" / "account-manager"
    mars = root / "crates" / "mars"
    (core / "src").mkdir(parents=True)
    (am / "src-tauri").mkdir(parents=True)
    (am / "nix").mkdir(parents=True)
    (mars / "src" / "bin").mkdir(parents=True)
    (mars / "benches").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)

    (root / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/mars", "crates/account-manager"]\n',
        encoding="utf-8",
    )
    (root / "Cargo.lock").write_text(
        f'[[package]]\nname = "coding-agent-manager"\nversion = "{version}"\n',
        encoding="utf-8",
    )
    (mars / "Cargo.toml").write_text(
        '[package]\nname = "multi-agent-runtime-system"\nversion = "0.0.0"\n',
        encoding="utf-8",
    )
    (mars / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
    (mars / "src" / "lib.rs").write_text("", encoding="utf-8")
    (mars / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (mars / "src" / "bin" / "mars.rs").write_text("fn main() {}\n", encoding="utf-8")
    (mars / "benches" / "coordination.rs").write_text("fn main() {}\n", encoding="utf-8")

    (am / "rust-toolchain.toml").write_text(
        '[toolchain]\nchannel = "1.94.1"\ncomponents = ["clippy", "rustfmt"]\n',
        encoding="utf-8",
    )
    (am / "package.json").write_text(
        json.dumps({"name": "coding-agent-manager", "version": version}, indent=2) + "\n",
        encoding="utf-8",
    )
    (am / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "coding-agent-manager",
                "version": version,
                "lockfileVersion": 3,
                "packages": {"": {"name": "coding-agent-manager", "version": version}},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (core / "Cargo.toml").write_text(
        f'[package]\nname = "coding-agent-manager"\nversion = "{version}"\n',
        encoding="utf-8",
    )
    (core / "LICENSE").write_text("GPL-3.0-or-later\n", encoding="utf-8")
    (core / "src" / "lib.rs").write_text("", encoding="utf-8")

    (am / "src-tauri" / "Cargo.toml").write_text(
        f'[package]\nname = "coding-agent-manager-desktop"\nversion = "{version}"\n\n'
        f'[dependencies]\ncoding_agent_manager_core = {{ package = "coding-agent-manager", path = "../../../crates/account-manager", version = "{version}" }}\n',
        encoding="utf-8",
    )
    (am / "src-tauri" / "Cargo.lock").write_text(
        f'[[package]]\nname = "coding-agent-manager"\nversion = "{version}"\n\n'
        f'[[package]]\nname = "coding-agent-manager-desktop"\nversion = "{version}"\n',
        encoding="utf-8",
    )
    (am / "src-tauri" / "tauri.conf.json").write_text(
        json.dumps({"productName": "MARS Desktop", "version": version}, indent=2) + "\n",
        encoding="utf-8",
    )
    (am / "src-tauri" / "deny.toml").write_text(
        "[licenses]\nexceptions = [\n"
        f'  {{ allow = ["GPL-3.0-or-later"], crate = "coding-agent-manager-desktop@{version}" }},\n'
        f'  {{ allow = ["GPL-3.0-or-later"], crate = "coding-agent-manager@{version}" }},\n'
        "]\n",
        encoding="utf-8",
    )
    (am / "nix" / "package.nix").write_text(
        f'stdenv.mkDerivation {{\n  pname = "coding-agent-manager";\n  version = "{version}";\n}}\n',
        encoding="utf-8",
    )
    (am / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n"
        f"## [{version}] - 2026-12-22\n\n- Added release verification tooling.\n",
        encoding="utf-8",
    )
    shutil.copyfile(REPO_ROOT / "apps" / "desktop" / "Dockerfile", am / "Dockerfile")
    shutil.copyfile(
        REPO_ROOT / "apps" / "desktop" / "Dockerfile.dockerignore",
        am / "Dockerfile.dockerignore",
    )
    shutil.copyfile(
        REPO_ROOT / ".github" / "workflows" / "account-manager.yml",
        root / ".github" / "workflows" / "account-manager.yml",
    )
    shutil.copyfile(
        REPO_ROOT / ".github" / "workflows" / "account-manager-release.yml",
        root / ".github" / "workflows" / "account-manager-release.yml",
    )


class WorkbenchReleaseVerificationTests(unittest.TestCase):
    def test_live_repository_passes_check_all_cli_under_isolated_python(self) -> None:
        expected_version = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "package.json").read_text(encoding="utf-8")
        )["version"]
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT_PATH), "--json", "check-all"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["versions"]["version"], expected_version)
        self.assertRegex(payload["versions"]["version"], vwr.SEMVER_RE)
        self.assertEqual(payload["versions"]["checked_sources"], 13)
        self.assertEqual(payload["dockerfile"]["runtime_user"], "relay")
        self.assertGreaterEqual(payload["dockerfile"]["runtime_uid"], 10000)
        self.assertGreater(payload["workflow"]["release_pinned_actions"], 0)

    def test_check_versions_accepts_workbench_tag_and_changelog_and_fails_on_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo_fixture(root, version="0.2.0")

            ok = vwr.check_versions(root, tag="workbench-v0.2.0", require_changelog=True)
            self.assertEqual(ok["version"], "0.2.0")
            self.assertEqual(ok["changelog_date"], "2026-12-22")

            # Bare vX.Y.Z tags are reserved for root MARS releases and rejected here.
            with self.assertRaisesRegex(vwr.VerificationError, "reserved for root MARS"):
                vwr.check_versions(root, tag="v0.2.0")

            # Mismatched or invalid-SemVer tags fail closed.
            for bad_tag in ("workbench-v0.2.1", "workbench-vnot-semver", "0.2.0"):
                with self.assertRaisesRegex(vwr.VerificationError, "does not match workbench version"):
                    vwr.check_versions(root, tag=bad_tag)

            # Missing changelog section fails closed.
            (root / "apps" / "desktop" / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [Unreleased]\n\n- Pending item.\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "must contain a dated"):
                vwr.check_versions(root, require_changelog=True)

            # Reject "various fixes" placeholder in CHANGELOG.
            (root / "apps" / "desktop" / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [0.2.0] - 2026-12-22\n\n- Various fixes.\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "placeholder"):
                vwr.check_versions(root, require_changelog=True)

            # Reject version mismatch in any synchronized file (e.g. nix/package.nix).
            (root / "apps" / "desktop" / "nix" / "package.nix").write_text(
                'stdenv.mkDerivation {\n  pname = "coding-agent-manager";\n  version = "0.1.9";\n}\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "version mismatch"):
                vwr.check_versions(root)

    def test_check_dockerfile_rejects_bypass_vectors_and_accepts_valid_json_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo_fixture(root)
            df = root / "apps" / "desktop" / "Dockerfile"
            ignore = root / "apps" / "desktop" / "Dockerfile.dockerignore"
            original = df.read_text(encoding="utf-8")
            original_ignore = ignore.read_text(encoding="utf-8")

            # Baseline fixture passes.
            res = vwr.check_dockerfile(root)
            self.assertEqual(res["runtime_user"], "relay")

            # Valid JSON-form COPY passes.
            df.write_text(
                original.replace(
                    "COPY Cargo.toml Cargo.lock ./",
                    'COPY ["Cargo.toml", "Cargo.lock", "./"]',
                ),
                encoding="utf-8",
            )
            self.assertEqual(vwr.check_dockerfile(root)["runtime_user"], "relay")
            df.write_text(original, encoding="utf-8")

            # Missing COPY source file fails closed.
            (root / "crates" / "mars" / "benches" / "coordination.rs").unlink()
            with self.assertRaisesRegex(vwr.VerificationError, "does not exist"):
                vwr.check_dockerfile(root)
            (root / "crates" / "mars" / "benches" / "coordination.rs").write_text("fn main() {}\n", encoding="utf-8")

            # Root user, root group, variable-expanded, or shell-injected USER specs all fail closed.
            for bad_user in (
                "USER root",
                "USER 0",
                "USER root:root",
                "USER root:0",
                "USER 0:root",
                "USER relay:0",
                "USER relay:root",
                "USER ${RUNAS}",
                "USER $RUNAS",
                "USER relay || true",
            ):
                df.write_text(original + f"\n{bad_user}\n", encoding="utf-8")
                with self.assertRaisesRegex(vwr.VerificationError, "non-root USER"):
                    vwr.check_dockerfile(root)

            # Multi-variable ENV, legacy 2-token ENV, and multi-ARG secret baking fail closed.
            for bad_env in (
                "\nENV HOME=/home/relay CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN=leaked\n",
                "\nENV CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN leaked_legacy\n",
                "\nARG SAFE=1 MY_SERVICE_API_KEY=leaked\n",
            ):
                df.write_text(original + bad_env, encoding="utf-8")
                with self.assertRaisesRegex(vwr.VerificationError, "must not bake secret"):
                    vwr.check_dockerfile(root)

            # Variable-expanded ENV/ARG names fail closed.
            df.write_text(original + "\nARG N=GH_TOKEN\nENV $N=leaked\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "literal identifier"):
                vwr.check_dockerfile(root)

            # Blank line inside a continuation, custom `# escape=`, unexpected `# syntax=`, ADD,
            # unknown opcodes, heredocs, and non-LF line separators all fail closed.
            df.write_text(
                original + "\nENV HOME=/home/relay \\\n\nCODING_AGENT_MANAGER_RELAY_AUTH_TOKEN=leaked\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "blank line inside line continuation"):
                vwr.check_dockerfile(root)

            df.write_text("# escape=`\n" + original, encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "forbids custom parser directive"):
                vwr.check_dockerfile(root)

            df.write_text(
                original.replace("docker/dockerfile:1", "docker/dockerfile:1-labs"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "unexpected parser syntax"):
                vwr.check_dockerfile(root)

            df.write_text(original + "\nADD Cargo.toml /tmp/Cargo.toml\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "forbids ADD"):
                vwr.check_dockerfile(root)

            df.write_text(original + "\nONBUILD RUN id\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "unrecognized or disallowed"):
                vwr.check_dockerfile(root)

            df.write_text(original + "\nBOGUSCMD foo\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "unrecognized or disallowed"):
                vwr.check_dockerfile(root)

            # Non-LF line separator in Dockerfile.dockerignore fails closed.
            df.write_text(original, encoding="utf-8")
            ignore.write_text("*\n!Cargo.toml\u2028!secret\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "control or line-separator"):
                vwr.check_dockerfile(root)
            ignore.write_text(original_ignore, encoding="utf-8")

            df.write_text(
                original.replace("USER relay\n", "")
                + "\nRUN <<EOF\nUSER relay || true\nEOF\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "forbids heredoc"):
                vwr.check_dockerfile(root)

            for hidden_sep in ("\u2028", "\x85", "\x0c"):
                df.write_text(
                    original.replace("USER relay\n", "")
                    + f'\nLABEL note="x{hidden_sep}USER relay"\n',
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(vwr.VerificationError, "control or line-separator"):
                    vwr.check_dockerfile(root)

            # Wrong ENTRYPOINT fails closed.
            df.write_text(
                original.replace(
                    'ENTRYPOINT ["/usr/local/bin/cam-relay"]',
                    'ENTRYPOINT ["/bin/sh"]',
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "ENTRYPOINT"):
                vwr.check_dockerfile(root)

            # Low UID (< 10000) fails closed.
            df.write_text(original.replace("--uid 10001", "--uid 999"), encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "UID >= 10000"):
                vwr.check_dockerfile(root)

            # Unpinned builder Rust channel mismatch fails closed.
            df.write_text(
                original.replace("rust:1.94.1-slim-bookworm", "rust:1.90.0-slim-bookworm"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "builder stage must pin"):
                vwr.check_dockerfile(root)

            # Dockerignore missing leading `*` fails closed.
            df.write_text(original, encoding="utf-8")
            ignore.write_text("!Cargo.toml\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "deny-all"):
                vwr.check_dockerfile(root)

            # Missing allow-list entry in Dockerfile.dockerignore fails closed.
            ignore.write_text("*\n!Cargo.toml\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "not allow-listed"):
                vwr.check_dockerfile(root)

            # Dotfile `.foo` must not match allow-list entry `!foo`.
            self.assertFalse(vwr._dockerignore_covers(["*", "!foo"], ".foo"))
            self.assertTrue(vwr._dockerignore_covers(["*", "!./foo"], "foo"))

            # COPY --from=<external image> fails closed.
            ignore.write_text(original_ignore, encoding="utf-8")
            df.write_text(
                original + "\nCOPY --from=alpine:latest /etc/os-release /tmp/os-release\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "must reference an earlier stage"):
                vwr.check_dockerfile(root)

            # JSON-form COPY with missing source fails closed.
            df.write_text(
                original.replace(
                    "COPY Cargo.toml Cargo.lock ./",
                    'COPY ["Cargo.toml", "nonexistent.txt", "./"]',
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "does not exist"):
                vwr.check_dockerfile(root)

    def test_checksum_generate_and_verify_fail_closed_on_tamper_extra_traversal_and_symlinks(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = pathlib.Path(tmp) / "stage"
            (stage / "sub").mkdir(parents=True)
            a_file = stage / "alpha.bin"
            b_file = stage / "sub" / "beta.txt"
            a_file.write_bytes(b"mars-workbench-alpha-payload\n")
            b_file.write_bytes(b"mars-workbench-beta-payload\n")

            entries = vwr.generate_checksums(stage)
            self.assertEqual([e.relative_path for e in entries], ["alpha.bin", "sub/beta.txt"])
            manifest_path = stage / "SHA256SUMS.txt"
            self.assertTrue(manifest_path.is_file())
            manifest_text = manifest_path.read_text(encoding="utf-8")
            expected_a = hashlib.sha256(b"mars-workbench-alpha-payload\n").hexdigest()
            self.assertIn(f"{expected_a}  alpha.bin\n", manifest_text)

            verified = vwr.verify_checksums(stage)
            self.assertEqual(verified, entries)

            # Stale temp manifest file from a crashed run fails closed.
            stale_tmp = stage / ".SHA256SUMS.txt.tmp-stale"
            stale_tmp.write_bytes(b"stale\n")
            with self.assertRaisesRegex(vwr.VerificationError, "stale temporary checksum"):
                vwr.generate_checksums(stage)
            with self.assertRaisesRegex(vwr.VerificationError, "stale temporary checksum"):
                vwr.verify_checksums(stage)
            stale_tmp.unlink()

            # Unicode line-separator characters (\x85, \u2028, \u2029) in filenames fail closed.
            for bad_sep in ("\x85", "\u2028", "\u2029"):
                with self.assertRaisesRegex(vwr.VerificationError, "line-separator"):
                    vwr._validate_relative_artifact_path(f"bad{bad_sep}name.bin", "SHA256SUMS.txt")

            # Unmanifested extra file fails closed by default.
            extra = stage / "untracked.bin"
            extra.write_bytes(b"unexpected\n")
            with self.assertRaisesRegex(vwr.VerificationError, "unmanifested extra"):
                vwr.verify_checksums(stage)
            self.assertEqual(len(vwr.verify_checksums(stage, require_complete=False)), 2)
            extra.unlink()

            # Tampered artifact fails closed.
            a_file.write_bytes(b"tampered!\n")
            with self.assertRaisesRegex(vwr.VerificationError, "SHA-256 mismatch"):
                vwr.verify_checksums(stage)
            a_file.write_bytes(b"mars-workbench-alpha-payload\n")

            # Duplicate entry fails closed.
            manifest_path.write_text(
                manifest_text + manifest_text.splitlines()[0] + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(vwr.VerificationError, "duplicate artifact entry"):
                vwr.verify_checksums(stage)

            # Path traversal entry fails closed.
            manifest_path.write_text(f"{expected_a}  ../outside.bin\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "unsafe path traversal"):
                vwr.verify_checksums(stage)

            # Self-referential manifest entry fails closed.
            manifest_path.write_text(f"{expected_a}  SHA256SUMS.txt\n", encoding="utf-8")
            with self.assertRaisesRegex(vwr.VerificationError, "must not list itself"):
                vwr.verify_checksums(stage)

            # UTF-8 BOM and CRLF line endings fail closed.
            manifest_path.write_bytes(b"\xef\xbb\xbf" + manifest_text.encode("utf-8"))
            with self.assertRaisesRegex(vwr.VerificationError, "UTF-8 BOM"):
                vwr.verify_checksums(stage)
            manifest_path.write_bytes(manifest_text.replace("\n", "\r\n").encode("utf-8"))
            with self.assertRaisesRegex(vwr.VerificationError, "LF line endings"):
                vwr.verify_checksums(stage)
            manifest_path.write_text(manifest_text, encoding="utf-8")

            # Symlink and FIFO inside artifact directory fail closed.
            if os.name == "posix":
                outside = pathlib.Path(tmp) / "outside-secret.txt"
                outside.write_bytes(b"secret\n")
                link = stage / "escape.txt"
                os.symlink(outside, link)
                try:
                    with self.assertRaisesRegex(vwr.VerificationError, "symlink"):
                        vwr.generate_checksums(stage)
                    with self.assertRaisesRegex(vwr.VerificationError, "symlink"):
                        vwr.verify_checksums(stage)
                    link.unlink()
                    real_manifest = pathlib.Path(tmp) / "external-sums.txt"
                    real_manifest.write_text(manifest_text, encoding="utf-8")
                    manifest_path.unlink()
                    os.symlink(real_manifest, manifest_path)
                    with self.assertRaises(vwr.VerificationError):
                        vwr.verify_checksums(stage)
                    manifest_path.unlink()
                    manifest_path.write_text(manifest_text, encoding="utf-8")
                    fifo = stage / "pipe.fifo"
                    os.mkfifo(fifo, 0o600)
                    try:
                        with self.assertRaisesRegex(vwr.VerificationError, "non-regular"):
                            vwr.generate_checksums(stage)
                    finally:
                        fifo.unlink()
                finally:
                    if link.is_symlink():
                        link.unlink()
                    self.assertTrue(stat.S_ISREG(manifest_path.lstat().st_mode))

    def test_check_workflow_rejects_all_permission_trigger_and_secret_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo_fixture(root)
            rel_wf = root / ".github" / "workflows" / "account-manager-release.yml"
            original = rel_wf.read_text(encoding="utf-8")

            # Unpinned tag action fails closed.
            rel_wf.write_text(
                original.replace(
                    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                    "actions/checkout@v7",
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(vwr.VerificationError, "40-hex commit SHA"):
                vwr.check_workflow(root)

            # Write permissions in any YAML form (quoted, unquoted, multiline, folded, tagged,
            # escaped, flow mapping, write-all, or YAML prefix keys `?`, `&`, `!`) fail closed.
            for bad_perm, expected_err in (
                (original.replace("contents: read", "contents: write"), "read\\|none"),
                (original.replace("contents: read", "contents:write"), "read\\|none"),
                (original.replace("contents: read", "contents: read\n  id-token: 'write'"), "read\\|none"),
                (original.replace("contents: read", 'contents: read\n  packages: "write"'), "read\\|none"),
                (original.replace("contents: read", "contents: read\n  id-token:\n    write"), "strict YAML"),
                (original.replace("contents: read", "contents: read\n  id-token: >-\n    write"), "forbids block scalar on `id-token`"),
                (original.replace("contents: read", "contents: read\n  id-token: !!str write"), "tag/anchor/alias"),
                (original.replace("contents: read", 'contents: read\n  id-token: "wr\\x69te"'), "hex/unicode escapes"),
                (original.replace("contents: read", "contents: read\n  actions: write"), "read\\|none"),
                (original + "\n    permissions: { contents: write, id-token: write }\n", "flow mapping"),
                (original + "\n    permissions: write-all\n", "write-all"),
                (original + "\n    &p permissions:\n      contents: write\n", "prefix/anchor/tag/explicit-key"),
                (original + "\n    ! permissions:\n      contents: write\n", "prefix/anchor/tag/explicit-key"),
                (original + "\n    ? permissions\n    :\n      contents: write\n", "prefix/anchor/tag/explicit-key"),
            ):
                rel_wf.write_text(bad_perm, encoding="utf-8")
                with self.assertRaisesRegex(vwr.VerificationError, expected_err):
                    vwr.check_workflow(root)

            # Blank line inside `on:` hiding a second trigger, or non-dispatch triggers, fail closed.
            for bad_on in (
                original.replace(
                    "  workflow_dispatch:",
                    "  workflow_dispatch:\n\n  push:\n    tags: ['workbench-v*']",
                ),
                original.replace("  workflow_dispatch:", "  schedule:\n    - cron: '0 0 * * *'\n  workflow_dispatch:"),
                original.replace("  workflow_dispatch:", "  pull_request_target:\n  workflow_dispatch:"),
                original.replace("  workflow_dispatch:", "  workflow_call:\n  workflow_dispatch:"),
            ):
                rel_wf.write_text(bad_on, encoding="utf-8")
                with self.assertRaisesRegex(vwr.VerificationError, "allow only `workflow_dispatch`"):
                    vwr.check_workflow(root)

            # Referencing any GitHub secret (dot, bracket, toJSON, inherit, `#` line inside run,
            # YAML \x/\u/\U escapes, or double-quoted backslash continuation) fails closed.
            for bad_secret, expected_err in (
                (
                    original.replace(
                        'RUST_BACKTRACE: "1"',
                        'RUST_BACKTRACE: "1"\n  APPLE_CERTIFICATE: ${{ secrets.APPLE_CERTIFICATE }}',
                    ),
                    "must not reference GitHub secrets",
                ),
                (
                    original.replace(
                        'RUST_BACKTRACE: "1"',
                        "RUST_BACKTRACE: \"1\"\n  APPLE_CERTIFICATE: ${{ secrets['APPLE_CERTIFICATE'] }}",
                    ),
                    "must not reference GitHub secrets",
                ),
                (
                    original.replace(
                        'RUST_BACKTRACE: "1"',
                        'RUST_BACKTRACE: "1"\n  DUMP: ${{ toJSON(secrets) }}',
                    ),
                    "must not reference GitHub secrets",
                ),
                (
                    original.replace(
                        'RUST_BACKTRACE: "1"',
                        'RUST_BACKTRACE: "1"\n  X: "${{ \\x73ecrets.APPLE_ID }}"',
                    ),
                    "hex/unicode escapes",
                ),
                (
                    original.replace(
                        'RUST_BACKTRACE: "1"',
                        'RUST_BACKTRACE: "1"\n  X: "${{ \\u0073ecrets.APPLE_ID }}"',
                    ),
                    "hex/unicode escapes",
                ),
                (
                    original.replace(
                        'RUST_BACKTRACE: "1"',
                        'RUST_BACKTRACE: "1"\n  X: "${{ \\U00000073ecrets.APPLE_ID }}"',
                    ),
                    "hex/unicode escapes",
                ),
                (
                    original.replace(
                        'RUST_BACKTRACE: "1"',
                        'RUST_BACKTRACE: "1"\n  X: "sec\\\n    rets"',
                    ),
                    "double-quoted line continuation",
                ),
                (original + "\n          # ${{ secrets.APPLE_ID }}\n", "must not reference GitHub secrets"),
                (original + "\n  sign:\n    secrets: inherit\n", "must not reference GitHub secrets"),
            ):
                rel_wf.write_text(bad_secret, encoding="utf-8")
                with self.assertRaisesRegex(vwr.VerificationError, expected_err):
                    vwr.check_workflow(root)

            # Local reusable workflow, multiline `uses:`, flow-mapping `uses:`, YAML prefix
            # `? uses` / `- &u uses:` / `- ! uses:`, and sibling `uses` after `- name: |` or
            # `- run: |` block scalars all fail closed.
            for bad_uses, expected_err in (
                (original + "\n  delegate:\n    uses: ./.github/workflows/sign.yml\n", "forbids local reusable workflow"),
                (original + "\n  delegate:\n    uses:\n      ./.github/workflows/sign.yml\n", "strict YAML"),
                (original + "\n      - { uses: evil/action@main }\n", "strict YAML"),
                (original + "\n      - &u uses: evil/action@main\n", "prefix/anchor/tag/explicit-key"),
                (original + "\n      - ! uses: evil/action@main\n", "prefix/anchor/tag/explicit-key"),
                (original + "\n      - ? uses\n        : evil/action@main\n", "prefix/anchor/tag/explicit-key"),
                (
                    original.replace(
                        "      - name: Verify shared-core lockfile compatibility",
                        "      - name: |\n          x\n        ? uses\n        : evil/action@main\n      - name: Verify shared-core lockfile compatibility",
                    ),
                    "forbids block scalar on `name`",
                ),
                (
                    original.replace(
                        "      - name: Verify shared-core lockfile compatibility",
                        "      - run: |\n          echo ok\n        ? uses\n        : evil/action@main\n      - name: Verify shared-core lockfile compatibility",
                    ),
                    "prefix/anchor/tag/explicit-key",
                ),
                (
                    original.replace(
                        "      - name: Verify shared-core lockfile compatibility",
                        "      - run: |\n          echo ok\n        &u uses: evil/action@main\n      - name: Verify shared-core lockfile compatibility",
                    ),
                    "prefix/anchor/tag/explicit-key",
                ),
                (
                    original.replace(
                        "      - name: Verify shared-core lockfile compatibility",
                        "      - run: |\n          echo ok\n        !!str uses: evil/action@main\n      - name: Verify shared-core lockfile compatibility",
                    ),
                    "prefix/anchor/tag/explicit-key",
                ),
            ):
                rel_wf.write_text(bad_uses, encoding="utf-8")
                with self.assertRaisesRegex(vwr.VerificationError, expected_err):
                    vwr.check_workflow(root)

            # Prefixed/tagged/escaped `uses` keys in CI workflow (account-manager.yml) also fail closed.
            rel_wf.write_text(original, encoding="utf-8")
            ci_wf = root / ".github" / "workflows" / "account-manager.yml"
            ci_original = ci_wf.read_text(encoding="utf-8")
            for ci_injection, expected_err in (
                ("\n      - ? uses\n        : evil/action@main\n", "forbids prefixed/tagged/explicit"),
                ("\n      - !<tag:yaml.org,2002:str> uses: evil/action@main\n", "forbids prefixed/tagged/explicit"),
                ("\n      - &a:b uses: evil/action@main\n", "forbids prefixed/tagged/explicit"),
                ("\n      - !e:x uses: evil/action@main\n", "forbids prefixed/tagged/explicit"),
                ('\n      - "u\\x73es": evil/action@main\n', "forbids quoted key with hex/unicode escapes"),
            ):
                ci_wf.write_text(ci_original + ci_injection, encoding="utf-8")
                with self.assertRaisesRegex(vwr.VerificationError, expected_err):
                    vwr.check_workflow(root)

    def test_non_posix_open_passes_o_binary_for_raw_checksums(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sample = root / "sample.bin"
            sample.write_bytes(b"line1\r\n\x1aline2\r\n")
            seen_flags: list[int] = []
            real_open = os.open

            def spy_open(path: str, flags: int, *args: object, **kwargs: object) -> int:
                seen_flags.append(flags)
                return real_open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))

            with (
                mock.patch.object(vwr.os, "name", "nt"),
                mock.patch.object(vwr.os, "O_BINARY", 0x8000, create=True),
                mock.patch.object(vwr.os, "open", side_effect=spy_open),
            ):
                fd = vwr._open_regular_nofollow(root, ("sample.bin",))
                os.close(fd)

            self.assertEqual(len(seen_flags), 1)
            self.assertTrue(seen_flags[0] & 0x8000)


if __name__ == "__main__":
    unittest.main()
