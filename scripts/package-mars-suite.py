#!/usr/bin/env python3
"""Build and stage the unified MARS Suite: MARS Desktop plus the bundled `mars` CLI.

The suite is the Tauri desktop app (`apps/desktop/`) built with the
`src-tauri/tauri.suite.conf.json` overlay, which declares the `mars` CLI as an
external binary (sidecar). Tauri looks the sidecar up as
`apps/desktop/src-tauri/binaries/mars-<target-triple>[.exe]`, so every build
first stages the freshly built and version-checked CLI there.

Subcommands (stdlib only, Python 3.9+, macOS/Linux/Windows):

  stage-cli      build or accept a `mars` binary, verify `--version`, stage sidecar
  build          stage the sidecar, run `tauri build`, verify the bundle artifacts
  print-version  print the crates/mars/Cargo.toml package version (used for release asset names)
  install-macos  build the .app, install it atomically and link `mars` into a bin dir

Every step fails closed with a non-zero exit status and an `error:` line on
stderr. Machine-readable summaries go to stdout as JSON; progress goes to stderr.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_DIR_NAME = "apps/desktop"
MARS_MANIFEST_RELATIVE = "crates/mars/Cargo.toml"
SUITE_CONFIG_RELATIVE = "src-tauri/tauri.suite.conf.json"
APP_BUNDLE_NAME = "MARS Desktop.app"
LEGACY_APP_BUNDLE_NAME = "MARS Workbench.app"
VERSION_TIMEOUT_SECONDS = 30

TARGET_TRIPLE_RE = re.compile(r"^[A-Za-z0-9_]+(?:-[A-Za-z0-9_.]+){2,3}$")
PACKAGE_SECTION_RE = re.compile(r"^\s*\[package\]\s*(?:#.*)?$")
ANY_SECTION_RE = re.compile(r"^\s*\[")
VERSION_ASSIGN_RE = re.compile(r'^\s*version\s*=\s*"([^"\n]+)"\s*(?:#.*)?$')

# Bundle name -> (path relative to the target's `bundle/` dir, glob).
BUNDLE_LAYOUT: Dict[str, "tuple[str, str]"] = {
    "app": ("macos", "*.app"),
    "dmg": ("dmg", "*.dmg"),
    "nsis": ("nsis", "*-setup.exe"),
    "deb": ("deb", "*.deb"),
    "rpm": ("rpm", "*.rpm"),
}


class SuiteError(RuntimeError):
    """Any packaging invariant that failed closed."""


def log(message: str) -> None:
    print(message, file=sys.stderr)


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def read_package_version(cargo_toml: Path) -> str:
    """Return `[package].version` from a Cargo manifest without a TOML parser."""
    try:
        lines = cargo_toml.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise SuiteError(f"cannot read {cargo_toml}: {exc}") from exc
    in_package = False
    for line in lines:
        if PACKAGE_SECTION_RE.match(line):
            in_package = True
            continue
        if in_package and ANY_SECTION_RE.match(line):
            break
        if in_package:
            match = VERSION_ASSIGN_RE.match(line)
            if match:
                return match.group(1)
    raise SuiteError(f"no [package] version found in {cargo_toml}")


def validate_target_triple(triple: str) -> str:
    if not isinstance(triple, str) or not TARGET_TRIPLE_RE.match(triple):
        raise SuiteError(f"invalid target triple: {triple!r}")
    return triple


def is_windows_target(triple: str) -> bool:
    return "-windows-" in validate_target_triple(triple)


def is_macos_target(triple: str) -> bool:
    return validate_target_triple(triple).endswith("-apple-darwin")


def cli_binary_name(triple: str) -> str:
    """Name of the cargo output binary for `triple`."""
    return "mars.exe" if is_windows_target(triple) else "mars"


def sidecar_filename(triple: str) -> str:
    """Tauri `externalBin` file name: `mars-<triple>[.exe]`."""
    return f"mars-{validate_target_triple(triple)}" + (".exe" if is_windows_target(triple) else "")


def cargo_binary_path(repo_root: Path, triple: str) -> Path:
    return repo_root / "target" / triple / "release" / cli_binary_name(triple)


def validate_mars_version_output(output: str, expected_version: str) -> List[str]:
    """Check `mars --version` output; return its lines.

    The first line must be exactly `mars <expected_version>`. `package_version=`
    lines, when present, must agree. Anything else fails closed.
    """
    lines = [line.rstrip("\r") for line in output.splitlines()]
    if not lines or not lines[0].strip():
        raise SuiteError("mars --version printed nothing")
    if lines[0] != f"mars {expected_version}":
        raise SuiteError(f"unexpected mars --version first line {lines[0]!r}; expected 'mars {expected_version}'")
    for line in lines[1:]:
        if line.startswith("package_version=") and line != f"package_version={expected_version}":
            raise SuiteError(f"mars --version {line!r} does not match Cargo.toml version {expected_version}")
    return lines


def parse_bundles(value: str) -> List[str]:
    """Parse and validate a comma-separated bundle list, preserving order."""
    bundles: List[str] = []
    for raw in value.split(","):
        name = raw.strip()
        if not name:
            raise SuiteError(f"empty bundle name in {value!r}")
        if name not in BUNDLE_LAYOUT:
            raise SuiteError(f"unsupported bundle {name!r}; allowed: {', '.join(sorted(BUNDLE_LAYOUT))}")
        if name not in bundles:
            bundles.append(name)
    if not bundles:
        raise SuiteError("at least one bundle is required")
    return bundles


def bundle_root(repo_root: Path, triple: str) -> Path:
    return repo_root / APP_DIR_NAME / "src-tauri" / "target" / triple / "release" / "bundle"


def find_bundle_artifacts(repo_root: Path, triple: str, bundles: Sequence[str]) -> Dict[str, List[Path]]:
    """Return the produced artifacts for each requested bundle; fail if any is missing."""
    root = bundle_root(repo_root, triple)
    found: Dict[str, List[Path]] = {}
    for name in bundles:
        subdir, pattern = BUNDLE_LAYOUT[name]
        matches = sorted(root.joinpath(subdir).glob(pattern)) if root.joinpath(subdir).is_dir() else []
        if not matches:
            raise SuiteError(f"no {name} bundle found under {root / subdir} (pattern {pattern})")
        found[name] = matches
    return found


def tauri_build_command(
    npx: str, triple: str, bundles: Sequence[str], *, no_sign: bool
) -> List[str]:
    command = [
        npx,
        "tauri",
        "build",
        "--ci",
        "--config",
        SUITE_CONFIG_RELATIVE,
        "--features",
        "desktop",
        "--target",
        triple,
        "--bundles",
        ",".join(bundles),
    ]
    if no_sign:
        command.append("--no-sign")
    command.extend(["--", "--locked"])
    return command


def ensure_real_directory(path: Path, *, create: bool) -> None:
    """Require `path` to be a real (non-symlink) directory, optionally creating it."""
    if path.is_symlink():
        raise SuiteError(f"refusing symlinked directory: {path}")
    if path.exists():
        if not path.is_dir():
            raise SuiteError(f"not a directory: {path}")
        return
    if not create:
        raise SuiteError(f"directory does not exist: {path}")
    path.mkdir(parents=True)
    if path.is_symlink() or not path.is_dir():
        raise SuiteError(f"refusing symlinked directory: {path}")


def stage_sidecar(src: Path, binaries_dir: Path, triple: str) -> Path:
    """Atomically copy `src` to `<binaries_dir>/mars-<triple>[.exe]` (mode 0755 on POSIX).

    Never writes through a symlinked `binaries_dir` or destination.
    """
    name = sidecar_filename(triple)
    if src.is_symlink() or not src.is_file():
        raise SuiteError(f"mars binary must be a regular file (not a symlink): {src}")
    ensure_real_directory(binaries_dir, create=True)
    dest = binaries_dir / name
    if dest.is_symlink():
        raise SuiteError(f"refusing to replace symlinked sidecar: {dest}")
    if dest.exists() and not dest.is_file():
        raise SuiteError(f"sidecar destination is not a regular file: {dest}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{name}.tmp-", dir=os.fspath(binaries_dir))
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as source:
            shutil.copyfileobj(source, out)
            out.flush()
            os.fsync(out.fileno())
        if os.name == "posix":
            os.chmod(tmp_name, 0o755)
        os.replace(tmp_name, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    return dest


class LinkReplacement:
    """Previous state of a link path, kept until the new link is committed.

    `previous_target` is set when a symlink was replaced; `backup` when a standalone
    regular file was (an `os.link`/copy preserved before the atomic swap).
    """

    def __init__(self, link: Path, previous_target: Optional[str], backup: Optional[Path]):
        self.link = link
        self.previous_target = previous_target
        self.backup = backup

    def commit(self) -> None:
        if self.backup is not None:
            with contextlib.suppress(OSError):
                self.backup.unlink()
        self.backup = None

    def rollback(self) -> None:
        """Put back exactly what was at `link` before (or remove the new link)."""
        if self.backup is not None:
            os.replace(self.backup, self.link)
            self.backup = None
        elif self.previous_target is not None:
            _replace_with_symlink(self.link, self.previous_target)
        elif self.link.is_symlink():
            self.link.unlink()


def _replace_with_symlink(link: Path, target: "os.PathLike[str] | str") -> None:
    parent = link.parent
    tmp = parent / f".{link.name}.tmp-{os.getpid()}"
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    os.symlink(target, tmp)
    try:
        os.replace(tmp, link)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def atomic_symlink(link: Path, target: Path, *, replace_existing_file: bool = False) -> LinkReplacement:
    """Point `link` at `target` atomically.

    An existing symlink is always replaceable. A standalone regular file (for example a
    previous `cargo install` binary) is only replaced with `replace_existing_file=True`;
    anything else (directories, ...) is refused. The returned `LinkReplacement` remembers
    the previous state so a failed post-install check can restore it.
    """
    previous_target: Optional[str] = None
    backup: Optional[Path] = None
    if link.is_symlink():
        previous_target = os.readlink(link)
    elif link.exists():
        if not (replace_existing_file and link.is_file()):
            hint = "; pass --replace-existing-cli to replace a standalone binary" if link.is_file() else ""
            raise SuiteError(f"refusing to replace existing non-symlink {link}; remove it manually first{hint}")
        backup = link.parent / f".{link.name}.backup-{os.getpid()}"
        if backup.exists() or backup.is_symlink():
            raise SuiteError(f"stale link backup exists, remove it first: {backup}")
        try:
            os.link(link, backup)
        except OSError:
            shutil.copy2(link, backup)
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        _replace_with_symlink(link, target)
    except BaseException:
        if backup is not None:
            with contextlib.suppress(OSError):
                backup.unlink()
        raise
    return LinkReplacement(link, previous_target, backup)


def remove_legacy_workbench(applications_dir: Path) -> Optional[Path]:
    """Remove `MARS Workbench.app` if present; return the removed path or None."""
    legacy = applications_dir / LEGACY_APP_BUNDLE_NAME
    if legacy.is_symlink():
        legacy.unlink()
        return legacy
    if not legacy.exists():
        return None
    if not legacy.is_dir():
        raise SuiteError(f"legacy app path is not a directory: {legacy}")
    shutil.rmtree(legacy)
    return legacy


CopyTree = Callable[[Path, Path], None]


def default_copytree(src: Path, dest: Path) -> None:
    """Copy an app bundle preserving symlinks, modes and (via ditto) all metadata."""
    ditto = shutil.which("ditto")
    if ditto:
        subprocess.run([ditto, os.fspath(src), os.fspath(dest)], check=True)
    else:
        shutil.copytree(src, dest, symlinks=True)


class AppInstall:
    """Result of swapping an app bundle; keeps the previous copy until committed."""

    def __init__(self, installed: Path, backup: Optional[Path]):
        self.installed = installed
        self.backup = backup

    def commit(self) -> None:
        if self.backup is not None and self.backup.exists():
            try:
                shutil.rmtree(self.backup)
            except OSError as exc:
                log(f"warning: could not remove backup {self.backup}: {exc}")
        self.backup = None

    def rollback(self) -> None:
        """Restore the previous app (or remove the new one if there was none)."""
        if self.installed.exists() or self.installed.is_symlink():
            shutil.rmtree(self.installed, ignore_errors=True)
        if self.backup is not None and self.backup.exists():
            os.rename(self.backup, self.installed)
        self.backup = None


def install_app_bundle(src_app: Path, applications_dir: Path, copytree: CopyTree = default_copytree) -> AppInstall:
    """Stage `src_app` beside the destination, then swap it in, keeping a backup."""
    if src_app.is_symlink() or not src_app.is_dir():
        raise SuiteError(f"app bundle is not a real directory: {src_app}")
    applications_dir.mkdir(parents=True, exist_ok=True)
    dest = applications_dir / src_app.name
    if dest.is_symlink():
        raise SuiteError(f"refusing to replace symlinked app: {dest}")
    pid = os.getpid()
    staging = applications_dir / f".{src_app.name}.staging-{pid}"
    backup = applications_dir / f".{src_app.name}.backup-{pid}"
    for stale in (staging, backup):
        if stale.exists() or stale.is_symlink():
            raise SuiteError(f"stale install scratch path exists, remove it first: {stale}")
    try:
        copytree(src_app, staging)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    moved_backup: Optional[Path] = None
    try:
        if dest.exists():
            os.rename(dest, backup)
            moved_backup = backup
        os.rename(staging, dest)
    except BaseException:
        if moved_backup is not None and not dest.exists():
            os.rename(moved_backup, dest)
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return AppInstall(dest, moved_backup)


# ---------------------------------------------------------------------------
# Subprocess-using steps
# ---------------------------------------------------------------------------


def run_mars_version(binary: Path, expected_version: str) -> List[str]:
    """Execute `<binary> --version` and validate it against `expected_version`."""
    try:
        completed = subprocess.run(
            [os.fspath(binary), "--version"],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SuiteError(f"could not run {binary} --version: {exc}") from exc
    if completed.returncode != 0:
        raise SuiteError(f"{binary} --version exited {completed.returncode}: {completed.stderr.strip()}")
    return validate_mars_version_output(completed.stdout, expected_version)


def build_cli(repo_root: Path, triple: str) -> Path:
    cargo = shutil.which("cargo")
    if cargo is None:
        raise SuiteError("cargo not found on PATH")
    command = [cargo, "build", "--locked", "--release", "--bin", "mars", "--target", triple]
    log("+ " + " ".join(command))
    result = subprocess.run(command, cwd=repo_root, check=False)
    if result.returncode != 0:
        raise SuiteError(f"cargo build failed with exit status {result.returncode}")
    binary = cargo_binary_path(repo_root, triple)
    if not binary.is_file():
        raise SuiteError(f"cargo did not produce {binary}")
    return binary


def stage_cli(
    repo_root: Path,
    triple: str,
    *,
    mars_bin: Optional[Path],
    build: bool,
    skip_version_exec: bool,
) -> Dict[str, object]:
    validate_target_triple(triple)
    if build == (mars_bin is not None):
        raise SuiteError("pass exactly one of --build or --mars-bin")
    version = read_package_version(repo_root / MARS_MANIFEST_RELATIVE)
    source = build_cli(repo_root, triple) if build else mars_bin
    assert source is not None
    version_lines: Optional[List[str]] = None
    if skip_version_exec:
        log(f"warning: skipping `{source} --version` execution check for {triple}")
    else:
        version_lines = run_mars_version(source, version)
    dest = stage_sidecar(source, repo_root / APP_DIR_NAME / "src-tauri" / "binaries", triple)
    return {
        "target": triple,
        "version": version,
        "source": os.fspath(source),
        "sidecar": os.fspath(dest),
        "version_checked": version_lines is not None,
        "version_output": version_lines,
    }


def run_tauri_build(repo_root: Path, triple: str, bundles: Sequence[str], *, no_sign: bool) -> None:
    app_dir = repo_root / APP_DIR_NAME
    if not (app_dir / SUITE_CONFIG_RELATIVE).is_file():
        raise SuiteError(f"missing suite config {app_dir / SUITE_CONFIG_RELATIVE}")
    if not (app_dir / "node_modules").is_dir():
        raise SuiteError(f"frontend dependencies missing; run `npm ci` in {app_dir}")
    npx = shutil.which("npx")
    if npx is None:
        raise SuiteError("npx not found on PATH")
    command = tauri_build_command(npx, triple, bundles, no_sign=no_sign)
    log(f"+ (cd {APP_DIR_NAME}) " + " ".join(command))
    result = subprocess.run(command, cwd=app_dir, check=False)
    if result.returncode != 0:
        raise SuiteError(f"tauri build failed with exit status {result.returncode}")


def build_suite(
    repo_root: Path,
    triple: str,
    bundles: Sequence[str],
    *,
    mars_bin: Optional[Path],
    no_sign: bool,
    skip_cli_build: bool,
    skip_version_exec: bool,
) -> Dict[str, object]:
    validate_target_triple(triple)
    sidecar = repo_root / APP_DIR_NAME / "src-tauri" / "binaries" / sidecar_filename(triple)
    staged: Optional[Dict[str, object]] = None
    if mars_bin is not None:
        staged = stage_cli(
            repo_root, triple, mars_bin=mars_bin, build=False, skip_version_exec=skip_version_exec
        )
    elif not skip_cli_build:
        staged = stage_cli(repo_root, triple, mars_bin=None, build=True, skip_version_exec=skip_version_exec)
    elif not sidecar.is_file() or sidecar.is_symlink():
        raise SuiteError(f"--skip-cli-build requires an already staged sidecar at {sidecar}")
    run_tauri_build(repo_root, triple, bundles, no_sign=no_sign)
    artifacts = find_bundle_artifacts(repo_root, triple, bundles)
    return {
        "target": triple,
        "bundles": list(bundles),
        "cli": staged if staged is not None else {"sidecar": os.fspath(sidecar), "reused": True},
        "artifacts": {name: [os.fspath(p) for p in paths] for name, paths in artifacts.items()},
    }


def host_macos_triple() -> str:
    return "aarch64-apple-darwin" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64-apple-darwin"


def install_macos(
    repo_root: Path,
    *,
    triple: str,
    applications_dir: Path,
    bin_dir: Path,
    mars_bin: Optional[Path],
    skip_build: bool,
    remove_legacy: bool,
    replace_existing_cli: bool = False,
    copytree: CopyTree = default_copytree,
) -> Dict[str, object]:
    if sys.platform != "darwin":
        raise SuiteError("install-macos only runs on macOS")
    if not is_macos_target(triple):
        raise SuiteError(f"install-macos needs an *-apple-darwin target, got {triple}")
    if triple != host_macos_triple():
        raise SuiteError(f"install-macos only supports the host architecture ({host_macos_triple()}), got {triple}")
    version = read_package_version(repo_root / MARS_MANIFEST_RELATIVE)
    built_app = bundle_root(repo_root, triple) / "macos" / APP_BUNDLE_NAME
    if skip_build:
        if not built_app.is_dir():
            raise SuiteError(f"--skip-build requires an existing {built_app}")
    else:
        build_suite(
            repo_root,
            triple,
            ["app"],
            mars_bin=mars_bin,
            no_sign=True,
            skip_cli_build=False,
            skip_version_exec=False,
        )
        if not built_app.is_dir():
            raise SuiteError(f"build did not produce {built_app}")

    built_cli = built_app / "Contents" / "MacOS" / "mars"
    verify_bundled_cli(built_cli, version)

    install = install_app_bundle(built_app, applications_dir, copytree)
    installed_app = install.installed
    installed_cli = installed_app / "Contents" / "MacOS" / "mars"
    link = bin_dir / "mars"
    replacement: Optional[LinkReplacement] = None
    try:
        verify_bundled_cli(installed_cli, version)
        replacement = atomic_symlink(link, installed_cli, replace_existing_file=replace_existing_cli)
        link_lines = run_mars_version(link, version)
    except BaseException:
        if replacement is not None:
            try:
                replacement.rollback()
            except OSError as exc:
                log(f"warning: could not restore previous {link}: {exc}")
        install.rollback()
        raise
    if replacement is not None:
        replacement.commit()
    install.commit()

    removed_legacy: Optional[Path] = None
    if remove_legacy:
        removed_legacy = remove_legacy_workbench(applications_dir)

    path_entries = os.environ.get("PATH", "").split(os.pathsep)
    return {
        "app": os.fspath(installed_app),
        "bundled_cli": os.fspath(installed_cli),
        "symlink": os.fspath(link),
        "symlink_target": os.readlink(link),
        "version": version,
        "version_output": link_lines,
        "removed_legacy_workbench": os.fspath(removed_legacy) if removed_legacy else None,
        "bin_dir_on_path": os.fspath(bin_dir) in path_entries,
    }


def verify_bundled_cli(cli: Path, version: str) -> List[str]:
    if not cli.is_file():
        raise SuiteError(f"bundled CLI missing: {cli}")
    if not os.access(cli, os.X_OK) or not (cli.stat().st_mode & stat.S_IXUSR):
        raise SuiteError(f"bundled CLI is not executable: {cli}")
    return run_mars_version(cli, version)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build and stage the MARS Suite (MARS Desktop + bundled mars CLI).")
    sub = parser.add_subparsers(dest="command", required=True)

    stage = sub.add_parser("stage-cli", help="Stage the mars CLI as a Tauri sidecar.")
    stage.add_argument("--target", required=True, help="Rust target triple.")
    stage.add_argument("--mars-bin", type=Path, help="Use this prebuilt mars binary instead of building.")
    stage.add_argument("--build", action="store_true", help="Run cargo build --locked --release --bin mars.")
    stage.add_argument(
        "--skip-version-exec",
        action="store_true",
        help="Do not execute the binary (cross-architecture targets that the host cannot run).",
    )

    sub.add_parser("print-version", help="Print the crates/mars/Cargo.toml package version.")

    build = sub.add_parser("build", help="Build suite installers with tauri build.")
    build.add_argument("--target", required=True)
    build.add_argument("--bundles", required=True, help="Comma list: app,dmg,nsis,deb,rpm.")
    build.add_argument("--mars-bin", type=Path)
    build.add_argument("--no-sign", action="store_true")
    build.add_argument("--skip-cli-build", action="store_true", help="Reuse an already staged sidecar.")
    build.add_argument("--skip-version-exec", action="store_true")

    mac = sub.add_parser("install-macos", help="Build and install MARS Desktop.app and link mars.")
    mac.add_argument("--target", default=None, help="Defaults to the host macOS triple.")
    mac.add_argument("--applications-dir", type=Path, default=Path("/Applications"))
    mac.add_argument("--bin-dir", type=Path, default=Path.home() / ".local" / "bin")
    mac.add_argument("--mars-bin", type=Path)
    mac.add_argument("--skip-build", action="store_true")
    mac.add_argument("--remove-legacy-workbench", action="store_true", help="Also remove MARS Workbench.app.")
    mac.add_argument(
        "--replace-existing-cli",
        action="store_true",
        help="Replace an existing standalone <bin-dir>/mars file (e.g. a cargo-installed binary) with the "
        "symlink; without this flag such a file is never overwritten.",
    )
    return parser


def run(args: argparse.Namespace, repo_root: Path = REPO_ROOT) -> Dict[str, object]:
    if args.command == "stage-cli":
        return stage_cli(
            repo_root,
            args.target,
            mars_bin=args.mars_bin,
            build=args.build,
            skip_version_exec=args.skip_version_exec,
        )
    if args.command == "build":
        return build_suite(
            repo_root,
            args.target,
            parse_bundles(args.bundles),
            mars_bin=args.mars_bin,
            no_sign=args.no_sign,
            skip_cli_build=args.skip_cli_build,
            skip_version_exec=args.skip_version_exec,
        )
    if args.command == "install-macos":
        return install_macos(
            repo_root,
            triple=args.target or host_macos_triple(),
            applications_dir=args.applications_dir,
            bin_dir=args.bin_dir,
            mars_bin=args.mars_bin,
            skip_build=args.skip_build,
            remove_legacy=args.remove_legacy_workbench,
            replace_existing_cli=args.replace_existing_cli,
        )
    raise SuiteError(f"unknown command {args.command!r}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "print-version":
        try:
            print(read_package_version(REPO_ROOT / MARS_MANIFEST_RELATIVE))
        except SuiteError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return 0
    try:
        summary = run(args)
    except SuiteError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2, sort_keys=True))
    if args.command == "install-macos":
        log(f"Installed {summary['app']}")
        log(f"Linked {summary['symlink']} -> {summary['symlink_target']}")
        if not summary["bin_dir_on_path"]:
            log(f"note: add {Path(str(summary['symlink'])).parent} to PATH to run `mars` from a shell")
    return 0


if __name__ == "__main__":
    sys.exit(main())
