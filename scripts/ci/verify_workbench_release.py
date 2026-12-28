#!/usr/bin/env python3
"""Release-readiness and checksum verification for MARS Desktop (M7).

Fail-closed stdlib-only verifier covering:
- Version parity across all synchronized MARS Desktop / coding-agent-manager files
  (manifests, lockfiles, Tauri config, cargo-deny policy, Nix wrapper, optional tag
  and CHANGELOG release heading).
- Headless relay container (`account-manager/Dockerfile` and
  `account-manager/Dockerfile.dockerignore`) build-input completeness, toolchain pin,
  non-root runtime user, and no-baked-secrets invariants.
- Deterministic `SHA256SUMS.txt` generation and fail-closed verification with
  O_NOFOLLOW descriptor traversal, symlink/traversal/duplicate refusal, and directory
  completeness enforcement.
- GitHub Actions workflow supply-chain checks (40-hex SHA action pinning, least-privilege
  read-only permissions for unsigned staging, and signing-secret isolation).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import shlex
import stat
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from typing import Any

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\r\n\x00]+)$")
NIX_VERSION_RE = re.compile(r'^\s*version\s*=\s*"([^"]+)";\s*$', re.MULTILINE)
FULL_SHA_PIN_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
CHANGELOG_HEADING_RE = re.compile(r"^##\s+\[([^\]]+)\]\s+-\s+(\d{4}-\d{2}-\d{2})\s*$")
SINGLE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

MAX_MANIFEST_BYTES = 4 * 1024 * 1024
HASH_CHUNK_BYTES = 64 * 1024

FORBIDDEN_CONTAINER_PATH_TOKENS = (
    ".env",
    "secret",
    "token",
    "credential",
    "auth.json",
    "route-rules.json",
    "relay-settings.json",
    "stored-accounts.json",
    "authority-connection.json",
)
FORBIDDEN_CONTAINER_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks")
FORBIDDEN_CONTAINER_ENV_PREFIXES = (
    "CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN",
    "CODING_AGENT_MANAGER_RELAY_TARGET_",
)
FORBIDDEN_CONTAINER_ENV_SUFFIXES = (
    "_API_KEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_PRIVATE_KEY",
    "_CREDENTIAL",
)


class VerificationError(RuntimeError):
    """Raised when any release or packaging invariant fails closed."""


@dataclass(frozen=True)
class ChecksumEntry:
    sha256: str
    relative_path: str


def _require_valid_semver(version: str, label: str) -> str:
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        raise VerificationError(f"{label} is not valid SemVer 2.0.0: {version!r}")
    return version


def _read_json(path: pathlib.Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerificationError(f"failed to parse JSON {path}: {exc}") from exc


def _read_toml(path: pathlib.Path) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise VerificationError(f"failed to parse TOML {path}: {exc}") from exc


def _extract_lock_versions(lock_path: pathlib.Path, package_name: str) -> list[str]:
    lock = _read_toml(lock_path)
    packages = lock.get("package", [])
    if not isinstance(packages, list):
        raise VerificationError(f"{lock_path} has non-list [[package]] table")
    return [
        str(pkg["version"])
        for pkg in packages
        if isinstance(pkg, dict) and pkg.get("name") == package_name and "version" in pkg
    ]


def _validate_changelog_release(changelog_path: pathlib.Path, version: str) -> str:
    try:
        text = changelog_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise VerificationError(f"failed to read {changelog_path}: {exc}") from exc

    lines = text.splitlines()
    found_idx: int | None = None
    release_date: str | None = None
    for idx, line in enumerate(lines):
        match = CHANGELOG_HEADING_RE.match(line.strip())
        if match and match.group(1) == version:
            date_str = match.group(2)
            try:
                datetime.date.fromisoformat(date_str)
            except ValueError as exc:
                raise VerificationError(
                    f"{changelog_path} heading for {version} has invalid ISO date {date_str!r}"
                ) from exc
            found_idx = idx
            release_date = date_str
            break

    if found_idx is None or release_date is None:
        raise VerificationError(
            f"{changelog_path} must contain a dated `## [{version}] - YYYY-MM-DD` section"
        )

    bullets: list[str] = []
    for line in lines[found_idx + 1 :]:
        if line.startswith("## "):
            break
        stripped = line.strip()
        if stripped.startswith("- "):
            item = stripped[2:].strip()
            if not item:
                raise VerificationError(
                    f"{changelog_path} section [{version}] contains an empty bullet item"
                )
            if "various fixes" in item.lower():
                raise VerificationError(
                    f"{changelog_path} section [{version}] forbids placeholder entry {item!r}"
                )
            bullets.append(item)

    if not bullets:
        raise VerificationError(
            f"{changelog_path} section [{version}] must list at least one concrete change bullet"
        )
    return release_date


def check_versions(
    repo_root: pathlib.Path,
    *,
    tag: str | None = None,
    require_changelog: bool = False,
) -> dict[str, Any]:
    """Verify synchronized version parity across all MARS Desktop files."""
    am_dir = repo_root / "account-manager"
    pkg_json = _read_json(am_dir / "package.json")
    pkg_lock = _read_json(am_dir / "package-lock.json")
    core_toml = _read_toml(am_dir / "core" / "Cargo.toml")
    tauri_toml = _read_toml(am_dir / "src-tauri" / "Cargo.toml")
    tauri_conf = _read_json(am_dir / "src-tauri" / "tauri.conf.json")
    deny_toml = _read_toml(am_dir / "src-tauri" / "deny.toml")

    try:
        nix_text = (am_dir / "nix" / "package.nix").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise VerificationError(f"failed to read account-manager/nix/package.nix: {exc}") from exc

    nix_matches = NIX_VERSION_RE.findall(nix_text)
    if len(nix_matches) != 1:
        raise VerificationError(
            f"account-manager/nix/package.nix must declare exactly one version attribute (found {nix_matches!r})"
        )

    root_lock_core = _extract_lock_versions(repo_root / "Cargo.lock", "coding-agent-manager")
    if len(root_lock_core) != 1:
        raise VerificationError(
            f"Cargo.lock must contain exactly one coding-agent-manager entry (found {root_lock_core!r})"
        )

    desktop_lock = am_dir / "src-tauri" / "Cargo.lock"
    desktop_lock_core = _extract_lock_versions(desktop_lock, "coding-agent-manager")
    desktop_lock_app = _extract_lock_versions(desktop_lock, "coding-agent-manager-desktop")
    if len(desktop_lock_core) != 1:
        raise VerificationError(
            f"account-manager/src-tauri/Cargo.lock must contain exactly one coding-agent-manager entry (found {desktop_lock_core!r})"
        )
    if len(desktop_lock_app) != 1:
        raise VerificationError(
            f"account-manager/src-tauri/Cargo.lock must contain exactly one coding-agent-manager-desktop entry (found {desktop_lock_app!r})"
        )

    exceptions = deny_toml.get("licenses", {}).get("exceptions", [])
    if not isinstance(exceptions, list):
        raise VerificationError("account-manager/src-tauri/deny.toml licenses.exceptions must be a list")

    deny_core = [
        entry["crate"].split("@", 1)[1]
        for entry in exceptions
        if isinstance(entry, dict)
        and isinstance(entry.get("crate"), str)
        and entry["crate"].startswith("coding-agent-manager@")
    ]
    deny_desktop = [
        entry["crate"].split("@", 1)[1]
        for entry in exceptions
        if isinstance(entry, dict)
        and isinstance(entry.get("crate"), str)
        and entry["crate"].startswith("coding-agent-manager-desktop@")
    ]
    if len(deny_core) != 1:
        raise VerificationError(
            f"account-manager/src-tauri/deny.toml must pin exactly one coding-agent-manager@<version> exception (found {deny_core!r})"
        )
    if len(deny_desktop) != 1:
        raise VerificationError(
            f"account-manager/src-tauri/deny.toml must pin exactly one coding-agent-manager-desktop@<version> exception (found {deny_desktop!r})"
        )

    lock_root_pkg = pkg_lock.get("packages", {}).get("", {})
    if not isinstance(lock_root_pkg, dict):
        raise VerificationError("account-manager/package-lock.json missing packages[''] entry")

    core_dep = tauri_toml.get("dependencies", {}).get("coding_agent_manager_core", {})
    if not isinstance(core_dep, dict) or not isinstance(core_dep.get("version"), str):
        raise VerificationError(
            "account-manager/src-tauri/Cargo.toml missing dependencies.coding_agent_manager_core.version"
        )

    sources = {
        "account-manager/package.json": pkg_json.get("version"),
        "account-manager/package-lock.json (top-level)": pkg_lock.get("version"),
        "account-manager/package-lock.json (packages[''])": lock_root_pkg.get("version"),
        "account-manager/core/Cargo.toml": core_toml.get("package", {}).get("version"),
        "account-manager/src-tauri/Cargo.toml": tauri_toml.get("package", {}).get("version"),
        "account-manager/src-tauri/Cargo.toml (core dep)": core_dep.get("version"),
        "account-manager/src-tauri/tauri.conf.json": tauri_conf.get("version"),
        "account-manager/src-tauri/deny.toml (core)": deny_core[0],
        "account-manager/src-tauri/deny.toml (desktop)": deny_desktop[0],
        "account-manager/nix/package.nix": nix_matches[0],
        "Cargo.lock (coding-agent-manager)": root_lock_core[0],
        "account-manager/src-tauri/Cargo.lock (coding-agent-manager)": desktop_lock_core[0],
        "account-manager/src-tauri/Cargo.lock (coding-agent-manager-desktop)": desktop_lock_app[0],
    }

    validated: dict[str, str] = {}
    for label, value in sources.items():
        validated[label] = _require_valid_semver(str(value) if value is not None else "", label)

    unique_versions = sorted(set(validated.values()))
    if len(unique_versions) != 1:
        detail = ", ".join(f"{k}={v}" for k, v in validated.items())
        raise VerificationError(f"MARS Desktop version mismatch across synchronized files: {detail}")

    version = unique_versions[0]
    expected_tag = f"workbench-v{version}"
    if tag is not None:
        if tag != expected_tag:
            raise VerificationError(
                f"release tag {tag!r} does not match workbench version {version!r} "
                f"(expected {expected_tag!r}; bare vX.Y.Z tags are reserved for root MARS releases)"
            )

    changelog_date: str | None = None
    if require_changelog:
        changelog_date = _validate_changelog_release(am_dir / "CHANGELOG.md", version)

    return {
        "version": version,
        "checked_sources": len(validated),
        "tag": tag,
        "changelog_date": changelog_date,
    }


ALLOWED_DOCKERFILE_OPCODES = frozenset(
    {
        "ARG",
        "CMD",
        "COPY",
        "ENTRYPOINT",
        "ENV",
        "EXPOSE",
        "FROM",
        "HEALTHCHECK",
        "LABEL",
        "RUN",
        "SHELL",
        "STOPSIGNAL",
        "USER",
        "VOLUME",
        "WORKDIR",
    }
)
VALID_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
VALID_USER_COMPONENT_RE = re.compile(r"^(?:[a-z_][a-z0-9_-]*|[1-9][0-9]*)$")
HEREDOC_RE = re.compile(r"<<-?\s*['\"]?[A-Za-z0-9_.-]+")


def _split_strict_lf_lines(text: str, label: str) -> list[str]:
    """Split text strictly on LF, stripping at most one trailing CR and rejecting control/Unicode line seps."""
    lines: list[str] = []
    for line_no, raw in enumerate(text.split("\n"), start=1):
        if raw.endswith("\r"):
            raw = raw[:-1]
        for ch in raw:
            code = ord(ch)
            if (code < 32 and ch != "\t") or code == 127 or ch in ("\x85", "\u2028", "\u2029"):
                raise VerificationError(
                    f"{label}:{line_no} contains forbidden control or line-separator character {ch!r}"
                )
        lines.append(raw)
    return lines


def _parse_dockerfile_instructions(text: str) -> list[tuple[str, str]]:
    """Join Dockerfile line continuations, enforce strict syntax, and strip comments."""
    instructions: list[tuple[str, str]] = []
    buffer = ""
    seen_instruction = False
    for line_no, raw_line in enumerate(_split_strict_lf_lines(text, "Dockerfile"), start=1):
        stripped = raw_line.strip()
        if not seen_instruction and stripped.startswith("#"):
            directive = re.match(r"^#\s*([a-zA-Z]+)\s*=\s*(.+)$", stripped)
            if directive is not None:
                key = directive.group(1).lower()
                val = directive.group(2).strip()
                if key == "escape":
                    raise VerificationError(
                        f"Dockerfile:{line_no} forbids custom parser directive `# escape={val}`"
                    )
                if key == "syntax" and val != "docker/dockerfile:1":
                    raise VerificationError(
                        f"Dockerfile:{line_no} unexpected parser syntax directive: {val!r}"
                    )
            continue
        if not stripped:
            if buffer:
                raise VerificationError(
                    f"Dockerfile:{line_no} blank line inside line continuation is forbidden"
                )
            continue
        if stripped.startswith("#"):
            continue
        seen_instruction = True
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        full_line = (buffer + stripped).strip()
        buffer = ""
        if not full_line:
            continue
        parts = full_line.split(None, 1)
        opcode = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""
        if opcode == "ADD":
            raise VerificationError(
                f"Dockerfile forbids ADD instruction (use explicit COPY instead): ADD {rest}"
            )
        if opcode not in ALLOWED_DOCKERFILE_OPCODES:
            raise VerificationError(
                f"Dockerfile:{line_no} unrecognized or disallowed instruction opcode: {opcode!r}"
            )
        if opcode in ("RUN", "COPY") and HEREDOC_RE.search(rest):
            raise VerificationError(
                f"Dockerfile:{line_no} forbids heredoc syntax in {opcode} instruction"
            )
        instructions.append((opcode, rest))
    if buffer.strip():
        raise VerificationError("Dockerfile ends with an unterminated line continuation")
    return instructions


def _check_forbidden_container_path(rel_path: str, context: str) -> None:
    lowered = rel_path.lower()
    for token in FORBIDDEN_CONTAINER_PATH_TOKENS:
        if token in lowered:
            raise VerificationError(
                f"{context} references forbidden secret/config path {rel_path!r} (matched {token!r})"
            )
    for suffix in FORBIDDEN_CONTAINER_SUFFIXES:
        if lowered.endswith(suffix):
            raise VerificationError(
                f"{context} references forbidden key/certificate path {rel_path!r}"
            )


def _parse_copy_sources(args: str) -> tuple[str | None, list[str]]:
    """Return (from_stage_or_none, source_paths) for a Dockerfile COPY instruction."""
    from_stage: str | None = None
    rest = args.strip()
    while rest.startswith("--"):
        parts = rest.split(None, 1)
        flag = parts[0]
        if flag.startswith("--from="):
            from_stage = flag.split("=", 1)[1]
        rest = parts[1].strip() if len(parts) > 1 else ""

    if rest.startswith("["):
        try:
            arr = json.loads(rest)
        except (ValueError, json.JSONDecodeError) as exc:
            raise VerificationError(f"malformed JSON-form COPY instruction: {args!r}") from exc
        if not isinstance(arr, list) or len(arr) < 2 or not all(isinstance(x, str) for x in arr):
            raise VerificationError(f"invalid JSON-form COPY instruction: {args!r}")
        positional = arr
    else:
        positional = shlex.split(rest)

    if len(positional) < 2:
        raise VerificationError(f"COPY instruction missing source or destination: {args!r}")
    return from_stage, positional[:-1]


def _strip_dot_slash(path: str) -> str:
    value = path
    while value.startswith("./"):
        value = value[2:]
    return value.rstrip("/")


def _dockerignore_covers(patterns: list[str], source_path: str) -> bool:
    norm = _strip_dot_slash(source_path)
    for pattern in patterns:
        if not pattern.startswith("!"):
            continue
        allowed = _strip_dot_slash(pattern[1:])
        if allowed == norm:
            return True
        if allowed.startswith(norm + "/"):
            return True
        if allowed.endswith("/**") and norm == allowed[:-3]:
            return True
    return False


def _extract_env_or_arg_names(opcode: str, rest: str) -> list[str]:
    """Extract every variable name defined by a Dockerfile ENV or ARG instruction."""
    try:
        tokens = shlex.split(rest)
    except ValueError as exc:
        raise VerificationError(f"malformed Dockerfile {opcode} instruction: {rest!r}") from exc
    if not tokens:
        raise VerificationError(f"empty Dockerfile {opcode} instruction")
    if opcode == "ENV" and "=" not in tokens[0]:
        names = [tokens[0].strip()]
    else:
        names = [tok.split("=", 1)[0].strip() for tok in tokens]
    for name in names:
        if not VALID_ENV_NAME_RE.match(name):
            raise VerificationError(
                f"Dockerfile {opcode} variable name must be a literal identifier (no `$` or metacharacters): {name!r}"
            )
    return names


def _is_valid_non_root_user_spec(spec: str) -> bool:
    """Return True only for a literal non-root `USER u[:g]` spec without metacharacters."""
    raw = spec.strip()
    parts = raw.split(":")
    if not (1 <= len(parts) <= 2):
        return False
    for part in parts:
        if not VALID_USER_COMPONENT_RE.match(part):
            return False
        if part == "root":
            return False
    return True


def check_dockerfile(repo_root: pathlib.Path) -> dict[str, Any]:
    """Verify headless relay Dockerfile and .dockerignore packaging/security invariants."""
    am_dir = repo_root / "account-manager"
    dockerfile_path = am_dir / "Dockerfile"
    dockerignore_path = am_dir / "Dockerfile.dockerignore"
    toolchain_path = am_dir / "rust-toolchain.toml"

    if not dockerfile_path.is_file():
        raise VerificationError(f"missing {dockerfile_path}")
    if not dockerignore_path.is_file():
        raise VerificationError(f"missing {dockerignore_path}")

    toolchain = _read_toml(toolchain_path)
    rust_channel = toolchain.get("toolchain", {}).get("channel")
    if not isinstance(rust_channel, str) or not rust_channel.strip():
        raise VerificationError(f"invalid [toolchain].channel in {toolchain_path}")
    rust_channel = rust_channel.strip()

    try:
        dockerfile_text = dockerfile_path.read_text(encoding="utf-8")
        dockerignore_text = dockerignore_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise VerificationError(f"failed to read container build files: {exc}") from exc

    ignore_lines = [
        line.strip()
        for line in _split_strict_lf_lines(dockerignore_text, "Dockerfile.dockerignore")
        if line.strip() and not line.strip().startswith("#")
    ]
    if not ignore_lines or ignore_lines[0] != "*":
        raise VerificationError(
            "account-manager/Dockerfile.dockerignore must start with deny-all `*` rule"
        )
    for line in ignore_lines[1:]:
        if line.startswith("!"):
            _check_forbidden_container_path(line[1:], "Dockerfile.dockerignore allow-list")

    instructions = _parse_dockerfile_instructions(dockerfile_text)
    stages: list[tuple[str, str]] = []
    copy_sources: list[str] = []
    builder_runs: list[str] = []
    runtime_runs: list[str] = []
    runtime_users: list[str] = []
    runtime_entrypoint: str | None = None
    current_stage: str | None = None

    for opcode, rest in instructions:
        if opcode == "FROM":
            parts = rest.split()
            image = parts[0]
            alias = ""
            if len(parts) >= 3 and parts[1].upper() == "AS":
                alias = parts[2]
            stages.append((alias, image))
            current_stage = alias or image
        elif opcode == "ADD":
            raise VerificationError(
                f"Dockerfile forbids ADD instruction (use explicit COPY instead): ADD {rest}"
            )
        elif opcode == "COPY":
            from_stage, sources = _parse_copy_sources(rest)
            if from_stage is not None:
                defined_aliases = {alias for alias, _ in stages if alias}
                if from_stage not in defined_aliases:
                    raise VerificationError(
                        f"Dockerfile COPY --from={from_stage!r} must reference an earlier stage "
                        f"(defined stages: {sorted(defined_aliases)})"
                    )
            else:
                for src in sources:
                    if src.startswith("/") or ".." in pathlib.PurePosixPath(src).parts:
                        raise VerificationError(
                            f"Dockerfile COPY source must be a safe repo-relative path: {src!r}"
                        )
                    _check_forbidden_container_path(src, "Dockerfile COPY")
                    candidate = (repo_root / src).resolve()
                    try:
                        candidate.relative_to(repo_root.resolve())
                    except ValueError as exc:
                        raise VerificationError(
                            f"Dockerfile COPY source escapes repository root: {src!r}"
                        ) from exc
                    if not candidate.exists():
                        raise VerificationError(
                            f"Dockerfile COPY source does not exist in repository: {src!r}"
                        )
                    if not _dockerignore_covers(ignore_lines, src):
                        raise VerificationError(
                            f"Dockerfile COPY source {src!r} is not allow-listed in Dockerfile.dockerignore"
                        )
                    copy_sources.append(src)
        elif opcode in ("ENV", "ARG"):
            for raw_name in _extract_env_or_arg_names(opcode, rest):
                var_name = raw_name.upper()
                if any(var_name.startswith(p) for p in FORBIDDEN_CONTAINER_ENV_PREFIXES) or any(
                    var_name.endswith(s) for s in FORBIDDEN_CONTAINER_ENV_SUFFIXES
                ):
                    raise VerificationError(
                        f"Dockerfile must not bake secret or relay-target variable via {opcode}: {var_name}"
                    )
        elif opcode == "RUN":
            if current_stage == "builder":
                builder_runs.append(rest)
            elif current_stage == "runtime":
                runtime_runs.append(rest)
        elif opcode == "USER":
            if current_stage == "runtime":
                runtime_users.append(rest.strip())
        elif opcode == "ENTRYPOINT":
            if current_stage == "runtime":
                runtime_entrypoint = rest.strip()

    expected_builder_prefix = f"rust:{rust_channel}-slim-bookworm"
    builder_images = [img for alias, img in stages if alias == "builder"]
    if len(builder_images) != 1 or not (
        builder_images[0] == expected_builder_prefix
        or builder_images[0].startswith(expected_builder_prefix + "@sha256:")
    ):
        raise VerificationError(
            f"Dockerfile builder stage must pin {expected_builder_prefix!r} (found {builder_images!r})"
        )

    if not stages or stages[-1][0] != "runtime":
        raise VerificationError("Dockerfile final stage must be named `runtime`")
    runtime_image = stages[-1][1]
    if not (
        runtime_image == "debian:bookworm-slim"
        or runtime_image.startswith("debian:bookworm-slim@sha256:")
    ):
        raise VerificationError(
            f"Dockerfile runtime stage must pin 'debian:bookworm-slim' (found {runtime_image!r})"
        )

    if not copy_sources:
        raise VerificationError("Dockerfile builder stage has no repository COPY inputs")

    joined_builder_runs = "\n".join(builder_runs)
    for required_flag in (
        "--manifest-path account-manager/core/Cargo.toml",
        "--locked",
        "--release",
        "--bin cam-relay",
    ):
        if required_flag not in joined_builder_runs:
            raise VerificationError(
                f"Dockerfile builder RUN missing required Cargo flag {required_flag!r}"
            )

    joined_runtime_runs = "\n".join(runtime_runs)
    if "useradd" not in joined_runtime_runs or "/usr/sbin/nologin" not in joined_runtime_runs:
        raise VerificationError(
            "Dockerfile runtime stage must create a dedicated non-login system user"
        )
    uid_match = re.search(r"--uid\s+(\d+)", joined_runtime_runs)
    if uid_match is None or int(uid_match.group(1)) < 10000:
        raise VerificationError(
            "Dockerfile runtime stage must pin a non-root UID >= 10000 for the relay user"
        )

    if not runtime_users or not _is_valid_non_root_user_spec(runtime_users[-1]):
        raise VerificationError(
            f"Dockerfile runtime stage must end with a literal non-root USER (found {runtime_users!r})"
        )
    if any(not _is_valid_non_root_user_spec(user) for user in runtime_users):
        raise VerificationError(
            f"Dockerfile runtime stage must only use literal non-root USER specs (found {runtime_users!r})"
        )

    if runtime_entrypoint != '["/usr/local/bin/cam-relay"]':
        raise VerificationError(
            f"Dockerfile runtime ENTRYPOINT must be ['\"/usr/local/bin/cam-relay\"'] (found {runtime_entrypoint!r})"
        )

    return {
        "builder_image": builder_images[0],
        "runtime_image": runtime_image,
        "copy_sources_checked": len(copy_sources),
        "runtime_user": runtime_users[-1],
        "runtime_uid": int(uid_match.group(1)),
    }


def _validate_relative_artifact_path(rel_posix: str, manifest_name: str) -> tuple[str, ...]:
    if not rel_posix or rel_posix.startswith("/") or "\\" in rel_posix:
        raise VerificationError(f"invalid relative artifact path in manifest: {rel_posix!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in ("\x85", "\u2028", "\u2029") for ch in rel_posix):
        raise VerificationError(f"control or line-separator character in artifact path: {rel_posix!r}")
    parts = tuple(rel_posix.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        raise VerificationError(f"unsafe path traversal segment in artifact path: {rel_posix!r}")
    if rel_posix == manifest_name:
        raise VerificationError(f"checksum manifest must not list itself: {manifest_name!r}")
    return parts


def _open_regular_nofollow(base_dir: pathlib.Path, parts: tuple[str, ...]) -> int:
    """Open a regular file under base_dir without following any symlinks."""
    if os.name == "posix" and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(os.fspath(base_dir), dir_flags)
        try:
            for segment in parts[:-1]:
                next_fd = os.open(segment, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
            file_fd = os.open(parts[-1], file_flags, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                raise VerificationError(f"artifact path {'/'.join(parts)!r} is not a regular file")
            return file_fd
        except BaseException:
            os.close(file_fd)
            raise

    # Non-POSIX fallback: check every component via lstat and confinement.
    root_resolved = base_dir.resolve()
    cursor = base_dir
    for segment in parts:
        cursor = cursor / segment
        st = os.lstat(cursor)
        if stat.S_ISLNK(st.st_mode):
            raise VerificationError(f"symlink refused at artifact path {'/'.join(parts)!r}")
    resolved = cursor.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise VerificationError(f"artifact path escapes directory: {'/'.join(parts)!r}") from exc
    st = os.lstat(cursor)
    if not stat.S_ISREG(st.st_mode):
        raise VerificationError(f"artifact path {'/'.join(parts)!r} is not a regular file")
    return os.open(os.fspath(cursor), os.O_RDONLY | getattr(os, "O_BINARY", 0))


def _sha256_fd(fd: int, *, max_bytes: int | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, HASH_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise VerificationError(f"file exceeds maximum allowed size ({max_bytes} bytes)")
        digest.update(chunk)
    return digest.hexdigest(), total


def _discover_artifacts(artifact_dir: pathlib.Path, manifest_name: str) -> list[str]:
    """Walk artifact_dir strictly without following symlinks and reject non-regular entries."""
    if not artifact_dir.exists() or artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise VerificationError(f"artifact directory must be a real non-symlink directory: {artifact_dir}")

    discovered: list[str] = []
    for root, dirs, files in os.walk(artifact_dir, topdown=True, followlinks=False):
        root_path = pathlib.Path(root)
        dirs.sort()
        files.sort()
        for dirname in dirs:
            entry = root_path / dirname
            st = os.lstat(entry)
            if stat.S_ISLNK(st.st_mode):
                raise VerificationError(
                    f"symlink directory refused inside artifact directory: {entry.relative_to(artifact_dir)}"
                )
            if not stat.S_ISDIR(st.st_mode):
                raise VerificationError(
                    f"non-directory entry refused inside artifact directory: {entry.relative_to(artifact_dir)}"
                )
        for filename in files:
            entry = root_path / filename
            rel_posix = entry.relative_to(artifact_dir).as_posix()
            if rel_posix.startswith(f".{manifest_name}.tmp-"):
                raise VerificationError(
                    f"stale temporary checksum file found in artifact directory: {rel_posix}"
                )
            if rel_posix == manifest_name:
                st = os.lstat(entry)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise VerificationError(
                        f"manifest path must be a regular non-symlink file: {manifest_name}"
                    )
                continue
            st = os.lstat(entry)
            if stat.S_ISLNK(st.st_mode):
                raise VerificationError(
                    f"symlink file refused inside artifact directory: {rel_posix}"
                )
            if not stat.S_ISREG(st.st_mode):
                raise VerificationError(
                    f"non-regular file refused inside artifact directory: {rel_posix}"
                )
            _validate_relative_artifact_path(rel_posix, manifest_name)
            discovered.append(rel_posix)

    discovered.sort()
    return discovered


def _validate_manifest_name(manifest_name: str) -> str:
    if not SINGLE_FILENAME_RE.match(manifest_name) or manifest_name in (".", ".."):
        raise VerificationError(f"manifest filename must be a simple basename: {manifest_name!r}")
    return manifest_name


def generate_checksums(
    artifact_dir: pathlib.Path,
    *,
    output_name: str = "SHA256SUMS.txt",
) -> list[ChecksumEntry]:
    """Generate a deterministic, atomically written SHA256SUMS manifest."""
    _validate_manifest_name(output_name)
    rel_paths = _discover_artifacts(artifact_dir, output_name)
    if not rel_paths:
        raise VerificationError(f"no release artifacts found in {artifact_dir}")

    entries: list[ChecksumEntry] = []
    for rel_posix in rel_paths:
        parts = _validate_relative_artifact_path(rel_posix, output_name)
        try:
            fd = _open_regular_nofollow(artifact_dir, parts)
        except OSError as exc:
            raise VerificationError(f"failed to open artifact {rel_posix!r}: {exc}") from exc
        try:
            digest, _ = _sha256_fd(fd)
        finally:
            os.close(fd)
        entries.append(ChecksumEntry(sha256=digest, relative_path=rel_posix))

    payload = "".join(f"{e.sha256}  {e.relative_path}\n" for e in entries).encode("utf-8")
    target = artifact_dir / output_name
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{output_name}.tmp-", dir=os.fspath(artifact_dir))
    try:
        try:
            os.fchmod(tmp_fd, 0o644)
        except AttributeError:
            pass
        with os.fdopen(tmp_fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    if os.name == "posix" and hasattr(os, "O_DIRECTORY"):
        dir_fd = os.open(
            os.fspath(artifact_dir),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    return entries


def verify_checksums(
    artifact_dir: pathlib.Path,
    *,
    manifest_name: str = "SHA256SUMS.txt",
    require_complete: bool = True,
) -> list[ChecksumEntry]:
    """Strictly verify a SHA256SUMS manifest against files in artifact_dir."""
    _validate_manifest_name(manifest_name)
    if not artifact_dir.exists() or artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise VerificationError(f"artifact directory must be a real non-symlink directory: {artifact_dir}")

    try:
        manifest_fd = _open_regular_nofollow(artifact_dir, (manifest_name,))
    except OSError as exc:
        raise VerificationError(
            f"failed to open checksum manifest {artifact_dir / manifest_name}: {exc}"
        ) from exc
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(manifest_fd, HASH_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MANIFEST_BYTES:
                raise VerificationError(
                    f"checksum manifest exceeds maximum allowed size ({MAX_MANIFEST_BYTES} bytes)"
                )
            chunks.append(chunk)
        raw_manifest = b"".join(chunks)
    finally:
        os.close(manifest_fd)

    if raw_manifest.startswith(b"\xef\xbb\xbf"):
        raise VerificationError("checksum manifest must not contain a UTF-8 BOM")
    try:
        manifest_text = raw_manifest.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"checksum manifest is not valid UTF-8: {exc}") from exc

    if "\r" in manifest_text:
        raise VerificationError("checksum manifest must use LF line endings without CR")
    if not manifest_text.endswith("\n"):
        raise VerificationError("checksum manifest must end with a trailing LF newline")
    raw_lines = manifest_text[:-1].split("\n")
    if not raw_lines or raw_lines == [""]:
        raise VerificationError("checksum manifest is empty")

    entries: list[ChecksumEntry] = []
    seen_paths: set[str] = set()
    for line_no, line in enumerate(raw_lines, start=1):
        match = SHA256_LINE_RE.match(line)
        if match is None:
            raise VerificationError(
                f"malformed checksum line {line_no} in {manifest_name}: {line!r}"
            )
        expected_hex, rel_posix = match.group(1), match.group(2)
        parts = _validate_relative_artifact_path(rel_posix, manifest_name)
        if rel_posix in seen_paths:
            raise VerificationError(
                f"duplicate artifact entry {rel_posix!r} on line {line_no} of {manifest_name}"
            )
        seen_paths.add(rel_posix)

        try:
            fd = _open_regular_nofollow(artifact_dir, parts)
        except OSError as exc:
            raise VerificationError(
                f"manifest artifact {rel_posix!r} could not be opened safely: {exc}"
            ) from exc
        try:
            actual_hex, _ = _sha256_fd(fd)
        finally:
            os.close(fd)

        if actual_hex != expected_hex:
            raise VerificationError(
                f"SHA-256 mismatch for {rel_posix!r}: expected {expected_hex}, got {actual_hex}"
            )
        entries.append(ChecksumEntry(sha256=actual_hex, relative_path=rel_posix))

    if require_complete:
        discovered = set(_discover_artifacts(artifact_dir, manifest_name))
        extra = sorted(discovered - seen_paths)
        if extra:
            raise VerificationError(
                f"unmanifested extra artifact(s) present in {artifact_dir}: {extra}"
            )

    return entries


WORKFLOW_USES_KEY_RE = re.compile(r"""^\s*(?:-\s*)?['"]?uses['"]?\s*:(.*)$""")
WORKFLOW_PREFIXED_USES_RE = re.compile(
    r"""^\s*(?:-\s+)?(?:[?&*!]\S*\s+)+['"]?uses['"]?(?:\s*:|\s|$)"""
)
WORKFLOW_QUOTED_ESCAPED_KEY_RE = re.compile(
    r"""^\s*(?:-\s+)?"[^"\n]*\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})[^"\n]*"\s*:"""
)
WORKFLOW_FLOW_USES_RE = re.compile(r"""\{[^}]*['"]?\buses\b['"]?\s*:""")
WORKFLOW_PERM_HEADER_RE = re.compile(r"""^(\s*)permissions\s*:(.*)$""")
WORKFLOW_PERM_ENTRY_RE = re.compile(r"""^(\s+)([a-z][a-z0-9-]*)\s*:\s*(read|none)\s*(?:#.*)?$""")
YAML_STRICT_KEY_LINE_RE = re.compile(r"^(\s*)(?:(-\s+))?([A-Za-z0-9_.-]+)\s*:(.*)$")
YAML_STRICT_LIST_ITEM_RE = re.compile(r"^(\s*)-\s+([A-Za-z0-9_./@-]+)\s*(?:#.*)?$")
YAML_BLOCK_SCALAR_VAL_RE = re.compile(r"^[|>][+-]?\d*\s*(?:#.*)?$")
YAML_GH_EXPR_RE = re.compile(r"\$\{\{[^{}]*\}\}")
YAML_TAG_RE = re.compile(r"(?:^|[\s:])![^\s]*")
YAML_ESCAPE_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})")
YAML_QUOTED_CONT_RE = re.compile(r'"[^"\n]*\\$')


def _validate_strict_workflow_yaml_subset(
    lines: list[str], workflow_path: pathlib.Path
) -> list[tuple[int, str]]:
    """Enforce a strict, unambiguous YAML subset outside block scalars.

    Returns `(line_no, line)` for every structural (non-block-scalar, non-comment,
    non-blank) line. Rejects explicit `?` keys, `&` anchors, `*` aliases, `!`/`!!`
    tags, `<<:` merge keys, quoted keys, flow mappings `{...}` outside `${{...}}`,
    hex/unicode escapes, and double-quoted backslash continuations so no YAML
    construct can disguise `permissions:`, `uses:`, `on:`, or `secrets`.
    """
    structural: list[tuple[int, str]] = []
    block_scalar_indent: int | None = None

    for line_no, line in enumerate(lines, start=1):
        # Always forbid secrets, YAML hex/unicode escapes, and write-all even inside block scalars.
        if re.search(r"\bsecrets\b", line, re.IGNORECASE):
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} must not reference GitHub secrets: {line.strip()!r}"
            )
        if YAML_ESCAPE_RE.search(line):
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} forbids YAML hex/unicode escapes: {line.strip()!r}"
            )
        if re.search(r"\bwrite-all\b", line, re.IGNORECASE):
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} forbids `write-all` permissions"
            )

        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))
        if block_scalar_indent is not None:
            if indent > block_scalar_indent:
                continue
            block_scalar_indent = None

        if stripped.startswith("#"):
            continue

        if YAML_QUOTED_CONT_RE.search(line.rstrip()):
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} forbids double-quoted line continuation: {stripped!r}"
            )

        # Reject explicit keys (?), anchors (&), aliases (*), tags (!), and merge keys (<<:).
        if re.match(r"^\s*(?:-\s+)?(?:[?&*!]|<<\s*:)", line):
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} forbids YAML prefix/anchor/tag/explicit-key syntax: {stripped!r}"
            )

        list_match = YAML_STRICT_LIST_ITEM_RE.match(line)
        if list_match is not None:
            structural.append((line_no, line))
            continue

        key_match = YAML_STRICT_KEY_LINE_RE.match(line)
        if key_match is None:
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} violates strict YAML key-value subset: {stripped!r}"
            )

        key_name = key_match.group(3)
        raw_val = key_match.group(4).strip()
        # Strip inline comment only when preceded by whitespace and not inside quotes.
        if raw_val and not (raw_val.startswith('"') or raw_val.startswith("'")):
            raw_val_no_comment = re.split(r"\s+#", raw_val, maxsplit=1)[0].strip()
        else:
            raw_val_no_comment = raw_val

        if raw_val_no_comment and re.match(r"^[!&*]", raw_val_no_comment):
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} forbids YAML tag/anchor/alias value on `{key_name}`: {stripped!r}"
            )

        val_without_expr = YAML_GH_EXPR_RE.sub("", raw_val_no_comment)
        if key_name != "run" and ("{" in val_without_expr or "}" in val_without_expr):
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} forbids YAML flow mapping on `{key_name}`: {stripped!r}"
            )
        if YAML_TAG_RE.search(val_without_expr) and key_name != "run":
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} forbids YAML tag token on `{key_name}`: {stripped!r}"
            )

        structural.append((line_no, line))
        if YAML_BLOCK_SCALAR_VAL_RE.match(raw_val):
            if key_name not in ("run", "path"):
                raise VerificationError(
                    f"unsigned staging workflow {workflow_path}:{line_no} forbids block scalar on `{key_name}` (allowed only on `run`/`path`)"
                )
            # Measure block-scalar baseline from the key column (after any `- ` list prefix)
            # so sibling keys in the same mapping item are never swallowed into the scalar.
            block_scalar_indent = indent + len(key_match.group(2) or "")

    return structural


def _check_pinned_workflow_actions(
    workflow_path: pathlib.Path,
    *,
    allow_local_reusable: bool = True,
) -> int:
    try:
        text = workflow_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise VerificationError(f"failed to read workflow {workflow_path}: {exc}") from exc

    lines = _split_strict_lf_lines(text, str(workflow_path))
    count = 0
    for line_no, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        if WORKFLOW_FLOW_USES_RE.search(line):
            raise VerificationError(
                f"{workflow_path}:{line_no} forbids flow-mapping `uses:` syntax: {line.strip()!r}"
            )
        if WORKFLOW_PREFIXED_USES_RE.match(line):
            raise VerificationError(
                f"{workflow_path}:{line_no} forbids prefixed/tagged/explicit `uses` key: {line.strip()!r}"
            )
        if WORKFLOW_QUOTED_ESCAPED_KEY_RE.match(line):
            raise VerificationError(
                f"{workflow_path}:{line_no} forbids quoted key with hex/unicode escapes: {line.strip()!r}"
            )
        key_match = WORKFLOW_USES_KEY_RE.match(line)
        if key_match is None:
            continue
        raw_val = key_match.group(1).split("#", 1)[0].strip()
        if not raw_val:
            raise VerificationError(
                f"{workflow_path}:{line_no} `uses:` must specify a same-line SHA-pinned action reference"
            )
        ref = raw_val.strip("\"'")
        if ref.startswith("./.github/workflows/"):
            if not allow_local_reusable:
                raise VerificationError(
                    f"{workflow_path}:{line_no} forbids local reusable workflow reference: {ref!r}"
                )
            continue
        if not FULL_SHA_PIN_RE.match(ref):
            raise VerificationError(
                f"{workflow_path}:{line_no} action reference must be pinned to a 40-hex commit SHA: {ref!r}"
            )
        count += 1
    return count


def _extract_top_level_yaml_block(lines: list[str], key: str) -> list[str]:
    """Return lines inside top-level YAML mapping block `key:` (preserving blank lines inside)."""
    start_idx: int | None = None
    key_re = re.compile(rf"^{re.escape(key)}:\s*(?:#.*)?$")
    top_key_re = re.compile(r"^[A-Za-z0-9_-]+:")
    for idx, line in enumerate(lines):
        if key_re.match(line):
            start_idx = idx + 1
            break
    if start_idx is None:
        raise VerificationError(f"missing top-level YAML block `{key}:`")
    block: list[str] = []
    for line in lines[start_idx:]:
        if line and not line[0].isspace() and not line.startswith("#") and top_key_re.match(line):
            break
        block.append(line)
    return block


def _verify_release_workflow_permissions(
    structural_lines: list[tuple[int, str]], workflow_path: pathlib.Path
) -> None:
    """Enforce that EVERY permissions block (top-level or job-level) only grants `read` or `none`."""
    saw_top_level_contents_read = False
    idx = 0
    while idx < len(structural_lines):
        line_no, line = structural_lines[idx]
        header = WORKFLOW_PERM_HEADER_RE.match(line)
        if header is None:
            idx += 1
            continue
        header_indent = len(header.group(1))
        inline_val = header.group(2).split("#", 1)[0].strip()
        if inline_val:
            if inline_val == "read-all":
                if header_indent == 0:
                    saw_top_level_contents_read = True
                idx += 1
                continue
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} forbids inline permissions value: {inline_val!r}"
            )
        idx += 1
        entries = 0
        while idx < len(structural_lines):
            sub_line_no, sub = structural_lines[idx]
            sub_indent = len(sub) - len(sub.lstrip(" "))
            if sub_indent <= header_indent:
                break
            entry = WORKFLOW_PERM_ENTRY_RE.match(sub)
            if entry is None:
                raise VerificationError(
                    f"unsigned staging workflow {workflow_path}:{sub_line_no} permissions entry must be "
                    f"`<scope>: read|none` (got {sub.strip()!r})"
                )
            scope, level = entry.group(2), entry.group(3)
            if header_indent == 0 and scope == "contents" and level == "read":
                saw_top_level_contents_read = True
            entries += 1
            idx += 1
        if entries == 0:
            raise VerificationError(
                f"unsigned staging workflow {workflow_path}:{line_no} has empty permissions block"
            )

    if not saw_top_level_contents_read:
        raise VerificationError(
            f"{workflow_path} top-level permissions must declare `contents: read`"
        )


def check_workflow(repo_root: pathlib.Path) -> dict[str, Any]:
    """Validate account-manager CI and unsigned release-staging workflows."""
    ci_workflow = repo_root / ".github" / "workflows" / "account-manager.yml"
    release_workflow = repo_root / ".github" / "workflows" / "account-manager-release.yml"

    ci_pins = _check_pinned_workflow_actions(ci_workflow, allow_local_reusable=True)
    ci_text = ci_workflow.read_text(encoding="utf-8")
    if "scripts/ci/verify_workbench_release.py" not in ci_text:
        raise VerificationError(
            f"{ci_workflow} must invoke scripts/ci/verify_workbench_release.py"
        )

    release_text = release_workflow.read_text(encoding="utf-8")
    release_lines = _split_strict_lf_lines(release_text, str(release_workflow))
    structural_lines = _validate_strict_workflow_yaml_subset(release_lines, release_workflow)

    release_pins = _check_pinned_workflow_actions(release_workflow, allow_local_reusable=False)
    if release_pins == 0:
        raise VerificationError(f"{release_workflow} has no pinned GitHub Actions steps")

    _verify_release_workflow_permissions(structural_lines, release_workflow)

    # Enforce strict allowlist on top-level `on:` triggers (handles blank lines and comments).
    on_block = _extract_top_level_yaml_block(release_lines, "on")
    trigger_keys: set[str] = set()
    min_indent: int | None = None
    for line in on_block:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if min_indent is None or indent < min_indent:
            min_indent = indent
    if min_indent is None:
        raise VerificationError(f"{release_workflow} has empty `on:` trigger block")
    for line in on_block:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == min_indent:
            key_match = re.match(r"^([A-Za-z0-9_-]+)\s*:", stripped)
            if key_match is None:
                raise VerificationError(
                    f"{release_workflow} has unsupported `on:` trigger syntax: {stripped!r}"
                )
            trigger_keys.add(key_match.group(1))
    if trigger_keys != {"workflow_dispatch"}:
        raise VerificationError(
            f"unsigned staging workflow {release_workflow} must allow only `workflow_dispatch` "
            f"(found triggers: {sorted(trigger_keys)})"
        )

    for required_token in (
        "scripts/ci/verify_workbench_release.py",
        "check-all",
        "generate-checksums",
        "verify-checksums",
        "APPLE_",
        "TAURI_SIGNING_",
        "account-manager/Dockerfile",
    ):
        if required_token not in release_text:
            raise VerificationError(
                f"{release_workflow} missing required release-staging token {required_token!r}"
            )

    return {
        "ci_pinned_actions": ci_pins,
        "release_pinned_actions": release_pins,
        "release_workflow": release_workflow.relative_to(repo_root).as_posix(),
    }


def check_all(
    repo_root: pathlib.Path,
    *,
    tag: str | None = None,
    require_changelog: bool = False,
) -> dict[str, Any]:
    return {
        "versions": check_versions(repo_root, tag=tag, require_changelog=require_changelog),
        "dockerfile": check_dockerfile(repo_root),
        "workflow": check_workflow(repo_root),
    }


def _default_repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[2]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify MARS Desktop release versions, Dockerfile invariants, workflows, and SHA256SUMS."
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=_default_repo_root(),
        help="Repository root directory (defaults to this script's parent repo).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("check-versions", help="Verify synchronized MARS Desktop versions.")
    p_ver.add_argument("--tag", default=None, help="Optional release tag (workbench-vX.Y.Z).")
    p_ver.add_argument(
        "--require-changelog",
        action="store_true",
        help="Require a dated, non-empty section in account-manager/CHANGELOG.md.",
    )

    sub.add_parser("check-dockerfile", help="Verify account-manager/Dockerfile security & completeness.")
    sub.add_parser("check-workflow", help="Verify account-manager release workflow supply-chain guards.")

    p_all = sub.add_parser("check-all", help="Run versions, Dockerfile, and workflow checks.")
    p_all.add_argument("--tag", default=None, help="Optional release tag (workbench-vX.Y.Z).")
    p_all.add_argument(
        "--require-changelog",
        action="store_true",
        help="Require a dated, non-empty section in account-manager/CHANGELOG.md.",
    )

    p_gen = sub.add_parser("generate-checksums", help="Generate deterministic SHA256SUMS.txt.")
    p_gen.add_argument("--dir", required=True, type=pathlib.Path, help="Staged artifacts directory.")
    p_gen.add_argument("--output", default="SHA256SUMS.txt", help="Manifest basename inside --dir.")

    p_chk = sub.add_parser("verify-checksums", help="Verify SHA256SUMS.txt fail-closed.")
    p_chk.add_argument("--dir", required=True, type=pathlib.Path, help="Staged artifacts directory.")
    p_chk.add_argument("--manifest", default="SHA256SUMS.txt", help="Manifest basename inside --dir.")
    p_chk.add_argument(
        "--allow-extra",
        action="store_true",
        help="Allow unmanifested extra regular files inside --dir (default: fail closed).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    repo_root = args.repo_root.resolve()
    try:
        if args.command == "check-versions":
            result: Any = check_versions(
                repo_root,
                tag=args.tag,
                require_changelog=args.require_changelog,
            )
        elif args.command == "check-dockerfile":
            result = check_dockerfile(repo_root)
        elif args.command == "check-workflow":
            result = check_workflow(repo_root)
        elif args.command == "check-all":
            result = check_all(
                repo_root,
                tag=args.tag,
                require_changelog=args.require_changelog,
            )
        elif args.command == "generate-checksums":
            entries = generate_checksums(args.dir, output_name=args.output)
            result = {
                "dir": str(args.dir),
                "output": args.output,
                "count": len(entries),
                "entries": [{"sha256": e.sha256, "path": e.relative_path} for e in entries],
            }
        elif args.command == "verify-checksums":
            entries = verify_checksums(
                args.dir,
                manifest_name=args.manifest,
                require_complete=not args.allow_extra,
            )
            result = {
                "dir": str(args.dir),
                "manifest": args.manifest,
                "verified_count": len(entries),
            }
        else:
            raise VerificationError(f"unsupported command {args.command!r}")
    except VerificationError as exc:
        print(f"workbench release verification failed: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(result, sort_keys=True, indent=2))
    else:
        print(f"workbench release verification passed ({args.command}): {json.dumps(result, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
