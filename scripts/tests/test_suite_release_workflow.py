"""Guard the unified MARS Suite release workflow (text-level, stdlib only)."""

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/mars-suite-release.yml"
VERIFIER = ROOT / "scripts/ci/verify_workbench_release.py"

USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(?:\s+#.*)?$")
PINNED_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")

EXPECTED_ACTIONS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-node": "8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
    "Swatinem/rust-cache": "d1527c8f67ef9af357290475d4af4b0fab8f12e0",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
}


def split_jobs(text):
    """Return {job_name: job_text} using the 2-space job headers under `jobs:`."""
    lines = text.splitlines()
    start = lines.index("jobs:")
    jobs, name, buf = {}, None, []
    for line in lines[start + 1:]:
        header = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if header:
            if name:
                jobs[name] = "\n".join(buf)
            name, buf = header.group(1), []
        elif name:
            buf.append(line)
    if name:
        jobs[name] = "\n".join(buf)
    return jobs


def top_level_block(text, key):
    lines = text.splitlines()
    start = lines.index(f"{key}:")
    block = []
    for line in lines[start + 1:]:
        if line and not line[0].isspace() and not line.startswith("#"):
            break
        block.append(line)
    return "\n".join(block)


class SuiteReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.jobs = split_jobs(cls.text)

    def test_jobs_present(self):
        self.assertEqual(
            list(self.jobs),
            ["preflight", "build-macos", "build-windows", "build-linux", "publish-draft-release"],
        )

    def test_triggers(self):
        on = top_level_block(self.text, "on")
        self.assertIn("  push:\n    tags:\n      - 'v[0-9]+.[0-9]+.[0-9]+*'", on)
        self.assertIn("  workflow_dispatch:", on)
        self.assertRegex(on, r"      release_tag:\n(?:        .*\n)*?        type: string")
        self.assertRegex(on, r"      publish_draft_release:\n(?:        .*\n)*?        type: boolean")
        self.assertRegex(on, r"publish_draft_release:\n(?:        .*\n)*?        default: true")
        self.assertNotIn("pull_request", on)
        self.assertNotIn("branches", on)

    def test_all_actions_pinned_to_full_sha(self):
        seen = {}
        for number, line in enumerate(self.text.splitlines(), start=1):
            if re.match(r"^\s*(?:-\s+)?uses\s*:", line):
                match = USES_RE.match(line)
                self.assertIsNotNone(match, f"line {number}: unparsable uses: {line!r}")
                ref = match.group(1)
                self.assertRegex(ref, PINNED_RE, f"line {number}: {ref} is not SHA pinned")
                self.assertFalse(ref.startswith("./"), f"line {number}: local action refs are not allowed")
                name, sha = ref.split("@")
                seen[name] = sha
        self.assertEqual(seen, EXPECTED_ACTIONS)

    def test_checkout_never_persists_credentials(self):
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                self.assertEqual(
                    job.count("uses: actions/checkout@"), job.count("persist-credentials: false")
                )

    def test_least_privilege_permissions(self):
        self.assertEqual(top_level_block(self.text, "permissions").strip(), "contents: read")
        self.assertNotIn("write-all", self.text)
        writers = [name for name, job in self.jobs.items() if re.search(r"^    permissions:", job, re.M)]
        self.assertEqual(writers, ["publish-draft-release"])
        publish = self.jobs["publish-draft-release"]
        self.assertIn("    permissions:\n      contents: write\n", publish)
        self.assertEqual(len(re.findall(r": write\b", self.text)), 1)
        self.assertEqual(len(re.findall(r"^\s*permissions:", self.text, re.M)), 2)

    def test_signing_secrets_only_reach_the_build_steps(self):
        secret_refs = re.findall(r"\$\{\{\s*secrets\.([A-Z0-9_]+)\s*\}\}", self.text)
        self.assertEqual(
            sorted(set(secret_refs)),
            sorted(
                [
                    "APPLE_CERTIFICATE",
                    "APPLE_CERTIFICATE_PASSWORD",
                    "APPLE_SIGNING_IDENTITY",
                    "APPLE_ID",
                    "APPLE_PASSWORD",
                    "APPLE_TEAM_ID",
                ]
            ),
        )
        for name in ("preflight", "build-linux", "publish-draft-release"):
            self.assertNotRegex(self.jobs[name], r"\$\{\{\s*secrets\.", name)
        self.assertIn("github.token", self.jobs["publish-draft-release"])

    def test_preflight_checks(self):
        job = self.jobs["preflight"]
        self.assertIn("runs-on: ubuntu-latest", job)
        self.assertIn("scripts/ci/check_repository_portability.py", job)
        self.assertIn("scripts/ci/verify_workbench_release.py check-all", job)
        self.assertIn("tomllib", job)
        self.assertIn("test_package_mars_suite.py", job)
        self.assertIn("test_suite_release_workflow.py", job)
        for name in ("build-macos", "build-windows", "build-linux"):
            self.assertIn("needs: preflight", self.jobs[name])

    def test_macos_job(self):
        job = self.jobs["build-macos"]
        self.assertIn("runs-on: macos-latest", job)
        self.assertRegex(job, r"- arch: aarch64\n\s+target: aarch64-apple-darwin\n\s+skip_version_exec: \"false\"")
        self.assertRegex(job, r"- arch: x86_64\n\s+target: x86_64-apple-darwin\n\s+skip_version_exec: \"true\"")
        self.assertIn('stage-cli --target "${TARGET}" --build', job)
        self.assertIn("--skip-version-exec", job)
        self.assertIn("--config src-tauri/tauri.suite.conf.json --bundles dmg", job)
        self.assertIn("--features desktop", job)
        self.assertIn('-- --locked', job)
        self.assertIn("--no-sign", job)
        self.assertIn('if [[ -z "${APPLE_SIGNING_IDENTITY:-}" ]]', job)
        self.assertIn("hdiutil verify", job)
        self.assertIn("LICENSE account-manager/NOTICE", job)
        self.assertIn("generate-checksums", job)
        self.assertIn("verify-checksums", job)
        self.assertIn("name: suite-stage-macos-${{ matrix.arch }}", job)
        # arch is part of the renamed DMG, so the two macOS images cannot collide.
        self.assertIn("mars-suite-${version}-${TARGET}.dmg", job)

    def test_windows_job(self):
        job = self.jobs["build-windows"]
        self.assertIn("runs-on: windows-latest", job)
        self.assertIn("TARGET: x86_64-pc-windows-msvc", job)
        self.assertIn("stage-cli --target \"${TARGET}\" --build", job)
        self.assertIn(
            "--config src-tauri/tauri.suite.conf.json --no-sign --bundles nsis --target x86_64-pc-windows-msvc --features desktop",
            job,
        )
        self.assertIn('-- --locked', job)
        self.assertNotIn("WINDOWS_CERTIFICATE_THUMBPRINT", job)
        self.assertNotIn("secrets.", job)
        self.assertIn("bundle/nsis/*-setup.exe", job)
        self.assertIn("-ne 1", job)
        self.assertIn("generate-checksums", job)
        self.assertIn("name: suite-stage-windows-x86_64", job)

    def test_linux_job(self):
        job = self.jobs["build-linux"]
        self.assertIn("runs-on: ubuntu-latest", job)
        self.assertIn("TARGET: x86_64-unknown-linux-gnu", job)
        for package in (
            "pkg-config", "libdbus-1-dev", "libwebkit2gtk-4.1-dev", "libappindicator3-dev",
            "librsvg2-dev", "libsoup-3.0-dev", "libsecret-1-dev", "patchelf", "rpm",
        ):
            self.assertIn(package, job)
        self.assertIn(
            "npx tauri build --ci --config src-tauri/tauri.suite.conf.json --no-sign --bundles deb,rpm --features desktop -- --locked",
            job,
        )
        self.assertIn("dpkg-deb -c", job)
        self.assertIn("rpm -qlp", job)
        self.assertIn(r"(^|[[:space:]])(\.?/)?usr/bin/mars$", job)
        self.assertEqual(job.count("usr/bin/mars"), 4)
        self.assertIn("name: suite-stage-linux-x86_64", job)

    def test_all_four_targets_covered(self):
        for target in (
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "x86_64-unknown-linux-gnu",
        ):
            self.assertIn(target, self.text)
        for name in ("build-macos", "build-windows", "build-linux"):
            self.assertEqual(self.jobs[name].count("--config src-tauri/tauri.suite.conf.json"), 1, name)

    def test_publish_job(self):
        job = self.jobs["publish-draft-release"]
        self.assertIn("needs: [build-macos, build-windows, build-linux]", job)
        self.assertIn("pattern: suite-stage-*", job)
        for artifact in (
            "suite-stage-macos-aarch64",
            "suite-stage-macos-x86_64",
            "suite-stage-windows-x86_64",
            "suite-stage-linux-x86_64",
        ):
            self.assertIn(artifact, job)
        self.assertIn("Release asset name collision", job)
        self.assertIn("verify-checksums", job)
        self.assertIn("generate-checksums", job)
        self.assertIn("name: mars-suite-release-assets", job)
        self.assertIn("if: github.event_name == 'push' || inputs.publish_draft_release == true", job)
        self.assertIn("GH_TOKEN: ${{ github.token }}", job)
        self.assertIn("gh release create", job)
        self.assertIn("--draft", job)
        self.assertIn("refusing to modify it", job)
        self.assertIn("xattr -cr", job)
        self.assertIn("SmartScreen", job)
        self.assertIn("Windows code signing needs a certificate-import step", job)
        self.assertIn("git/ref/tags/${tag}", job)
        self.assertIn("refusing to attach these assets", job)
        self.assertLess(
            job.index("refusing to attach these assets"),
            job.index("gh release create"),
        )
        self.assertNotIn("--latest", job)
        self.assertNotRegex(job, r"gh release (?:edit|create)[^\n]*--draft=false")

    def test_no_release_creation_outside_publish_job(self):
        for name, job in self.jobs.items():
            if name != "publish-draft-release":
                self.assertNotIn("gh release", job, name)

    def test_no_wildcard_or_pull_request_target_triggers(self):
        self.assertNotIn("pull_request_target", self.text)

    def test_no_workflow_text_claims_windows_signing(self):
        self.assertNotIn("THUMBPRINT", self.text)
        self.assertNotRegex(self.text, r"(?i)signed only when a certificate")

    def test_existing_release_verifier_still_passes(self):
        if sys.version_info < (3, 11):
            self.skipTest("verify_workbench_release.py requires tomllib (Python 3.11+)")
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(VERIFIER), "check-all"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


NSIS_HOOKS = ROOT / "account-manager/src-tauri/windows/nsis-hooks.nsh"
CLI_INSTALL_RS = ROOT / "account-manager/src-tauri/src/cli_install.rs"
# Longest plausible $SYSDIR, so the check does not depend on a stock C:\Windows.
LONG_SYSDIR = "C:\\Windows\\SysWOW64" + "x" * 40
NSIS_LIMIT = 1024


def parse_nsis_defines(text):
    """Return {name: raw value} for single-line `!define NAME "value"` / `value` lines."""
    defines = {}
    for match in re.finditer(r"^!define\s+(\w+)\s+(?:\"(.*)\"|`(.*)`)\s*$", text, re.M):
        defines[match.group(1)] = match.group(2) if match.group(2) is not None else match.group(3)
    return defines


def expand_nsis(value, defines):
    previous = None
    while previous != value:
        previous = value
        value = re.sub(r"\$\{(\w+)\}", lambda m: defines[m.group(1)], value)
    return value.replace("$$", "\0").replace("$SYSDIR", LONG_SYSDIR).replace("\0", "$")


class NsisPathHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = NSIS_HOOKS.read_text(encoding="utf-8")
        cls.defines = parse_nsis_defines(cls.text)
        cls.prefix = expand_nsis(cls.defines["MARS_PS_PREFIX"], cls.defines)
        cls.scripts = {
            "add": expand_nsis(cls.defines["MARS_PS_ADD"], cls.defines),
            "remove": expand_nsis(cls.defines["MARS_PS_REMOVE"], cls.defines),
        }

    def test_expanded_command_lines_stay_under_the_nsis_limit(self):
        for name, script in self.scripts.items():
            command = self.prefix + script + '"'
            self.assertLess(len(command), NSIS_LIMIT, f"{name}: {len(command)} chars")

    def test_path_is_written_as_expand_string_before_the_broadcast(self):
        for name, script in self.scripts.items():
            self.assertNotIn("SetEnvironmentVariable('Path'", script, name)
            write = script.index("$k.SetValue('Path',$u,'ExpandString')")
            close = script.index("$k.Close()", write)
            sync = script.index("SetEnvironmentVariable('MARS_PATH_SYNC','1','User')")
            clear = script.index("SetEnvironmentVariable('MARS_PATH_SYNC',$null,'User')")
            self.assertLess(write, close, name)
            self.assertLess(close, sync, name)
            self.assertLess(sync, clear, name)
            self.assertNotIn("`", script)
            self.assertNotIn('"', script)
        self.assertIn("$k.DeleteValue('Path',$false)", self.scripts["remove"])
        code = "\n".join(line for line in self.text.splitlines() if not line.lstrip().startswith(";"))
        self.assertNotIn("SetEnvironmentVariable('Path'", code)

    def test_powershell_is_addressed_through_sysdir_and_nsexec_preserves_r0(self):
        self.assertTrue(
            self.defines["MARS_PS_PREFIX"].startswith('"$SYSDIR\\WindowsPowerShell\\v1.0\\powershell.exe" '),
            self.defines["MARS_PS_PREFIX"],
        )
        self.assertNotRegex(self.text, r"(?m)^\s*nsExec::ExecToLog `powershell")
        for macro in ("NSIS_HOOK_POSTINSTALL", "NSIS_HOOK_PREUNINSTALL"):
            body = self.text.split(f"!macro {macro}")[1].split("!macroend")[0]
            lines = [line.strip() for line in body.splitlines() if line.strip() and not line.strip().startswith(";")]
            exec_at = next(i for i, line in enumerate(lines) if line.startswith("nsExec::ExecToLog"))
            self.assertEqual(lines[exec_at - 1], "Push $0", macro)
            self.assertEqual(lines[exec_at + 1 : exec_at + 3], ["Pop $0", "Pop $0"], macro)

    def test_rust_installer_script_matches_the_nsis_contract(self):
        source = CLI_INSTALL_RS.read_text(encoding="utf-8")
        script = re.search(r'ADD_TO_USER_PATH_SCRIPT: &str = r#"(.*)"#;', source).group(1)
        self.assertNotIn("SetEnvironmentVariable('Path'", script)
        self.assertLess(
            script.index("$k.SetValue('Path',$u,'ExpandString')"),
            script.index("SetEnvironmentVariable('MARS_PATH_SYNC','1','User')"),
        )
        self.assertNotIn("\"powershell.exe\"", source)


if __name__ == "__main__":
    unittest.main()
