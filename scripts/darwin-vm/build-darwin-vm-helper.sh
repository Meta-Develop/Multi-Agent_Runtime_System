#!/usr/bin/env bash
# Build and sign the dedicated macOS Virtualization.framework Swift helper outside Cargo.
# Enforces the macOS 12.0 deployment floor, clean-source provenance, single-process
# continuously retained parent/staging directory descriptors with strict uid+mode
# protection, virtualization entitlement, exclusive atomic directory publication
# (renameatx_np RENAME_EXCL), and post-publication digest+inode verification.

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: build-darwin-vm-helper.sh \
  --arch <arm64|x86_64> \
  --out-dir <DIR> \
  --signing-mode <adhoc|developer-id> \
  [--identity <CODESIGN_IDENTITY>] \
  [--team-id <APPLE_TEAM_ID>] \
  [--designated-requirement <REQUIREMENT>] \
  [--allow-dirty-local-compile] \
  [--run-preflight]
EOF
  exit 64
}

ARCH=""
OUT_DIR=""
SIGNING_MODE=""
SIGNING_IDENTITY=""
EXPECTED_TEAM_ID=""
DESIGNATED_REQUIREMENT=""
ALLOW_DIRTY_LOCAL=0
RUN_PREFLIGHT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --signing-mode)
      SIGNING_MODE="${2:-}"
      shift 2
      ;;
    --identity)
      SIGNING_IDENTITY="${2:-}"
      shift 2
      ;;
    --team-id)
      EXPECTED_TEAM_ID="${2:-}"
      shift 2
      ;;
    --designated-requirement)
      DESIGNATED_REQUIREMENT="${2:-}"
      shift 2
      ;;
    --allow-dirty-local-compile)
      ALLOW_DIRTY_LOCAL=1
      shift
      ;;
    --run-preflight)
      RUN_PREFLIGHT=1
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage
      ;;
  esac
done

[[ -n "$ARCH" && -n "$OUT_DIR" && -n "$SIGNING_MODE" ]] || usage

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build-darwin-vm-helper.sh must run on macOS (Darwin)" >&2
  exit 1
fi

case "$ARCH" in
  arm64|aarch64)
    SWIFT_ARCH="arm64"
    MANIFEST_ARCH="aarch64"
    ;;
  x86_64)
    SWIFT_ARCH="x86_64"
    MANIFEST_ARCH="x86_64"
    ;;
  *)
    echo "unsupported --arch: $ARCH (expected arm64 or x86_64)" >&2
    exit 64
    ;;
esac

case "$SIGNING_MODE" in
  adhoc)
    if [[ -n "$SIGNING_IDENTITY" || -n "$EXPECTED_TEAM_ID" || -n "$DESIGNATED_REQUIREMENT" ]]; then
      echo "--signing-mode adhoc refuses --identity, --team-id, and --designated-requirement" >&2
      exit 64
    fi
    ;;
  developer-id)
    if [[ -z "$SIGNING_IDENTITY" ]]; then
      echo "--signing-mode developer-id requires --identity" >&2
      exit 64
    fi
    if [[ "$ALLOW_DIRTY_LOCAL" -eq 1 ]]; then
      echo "--signing-mode developer-id refuses --allow-dirty-local-compile" >&2
      exit 64
    fi
    ;;
  *)
    echo "unsupported --signing-mode: $SIGNING_MODE (expected adhoc or developer-id)" >&2
    exit 64
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd -P)"

# Run the entire ancestor validation, private staging, Swift compile, codesign,
# receipt generation, exclusive atomic publish, and post-publish verification
# inside one Python process so parent_fd and stage_fd remain continuously pinned.
python3 - \
  "$REPO_ROOT" \
  "$OUT_DIR" \
  "$SWIFT_ARCH" \
  "$MANIFEST_ARCH" \
  "$SIGNING_MODE" \
  "$SIGNING_IDENTITY" \
  "$EXPECTED_TEAM_ID" \
  "$DESIGNATED_REQUIREMENT" \
  "$ALLOW_DIRTY_LOCAL" \
  "$RUN_PREFLIGHT" <<'PY'
import ctypes
import hashlib
import json
import os
import pathlib
import plistlib
import re
import secrets
import shutil
import stat
import subprocess
import sys

RENAME_EXCL = 0x00000004
EUID = os.geteuid()

(
    repo_root_s,
    out_dir_s,
    swift_arch,
    manifest_arch,
    signing_mode,
    signing_identity,
    expected_team_id,
    designated_req,
    allow_dirty_s,
    run_preflight_s,
) = sys.argv[1:]

allow_dirty = allow_dirty_s == "1"
run_preflight = run_preflight_s == "1"


def abs_canonical(raw: pathlib.Path, label: str) -> pathlib.Path:
    if not raw.is_absolute():
        raw = pathlib.Path.cwd() / raw
    if not raw.parts or raw.parts[0] != "/":
        raise SystemExit(f"error: {label} must be an absolute POSIX path")
    for comp in raw.parts[1:]:
        if comp in ("", ".", ".."):
            raise SystemExit(f"error: {label} contains non-canonical component '{comp}'")
    return raw


def open_protected_dir_chain(path: pathlib.Path, label: str) -> int:
    path = abs_canonical(path, label)
    parts = path.parts
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        st_root = os.fstat(cur_fd)
        if st_root.st_uid != 0 or (st_root.st_mode & 0o022) != 0:
            raise SystemExit("error: filesystem root '/' failed ownership/mode check")
        for idx, comp in enumerate(parts[1:]):
            is_leaf = idx == len(parts) - 2
            next_fd = os.open(comp, flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise SystemExit(f"error: {label} component '{comp}' is not a directory")
            if st.st_uid not in (0, EUID):
                raise SystemExit(f"error: {label} component '{comp}' has untrusted owner uid={st.st_uid}")
            writable = (st.st_mode & 0o022) != 0
            root_sticky = st.st_uid == 0 and (st.st_mode & 0o1000) != 0
            if is_leaf:
                if writable:
                    raise SystemExit(f"error: {label} ({path}) must not be group/world-writable")
            elif writable and not root_sticky:
                raise SystemExit(
                    f"error: {label} ancestor '{comp}' is group/world-writable without root-owned sticky bit"
                )
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def read_and_hash_regular(path: pathlib.Path, label: str) -> tuple[bytes, str, int, int, int]:
    path = abs_canonical(path, label)
    pfd = open_protected_dir_chain(path.parent, f"{label} parent")
    try:
        fd = os.open(
            path.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=pfd,
        )
    finally:
        os.close(pfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_nlink != 1:
            raise SystemExit(f"error: {label} ({path}) must be a non-empty single-link regular file")
        if st.st_uid not in (0, EUID) or (st.st_mode & 0o022) != 0:
            raise SystemExit(
                f"error: {label} ({path}) failed trusted-owner or non-group/world-writable checks"
            )
        chunks = []
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks), h.hexdigest(), total, st.st_dev, st.st_ino
    finally:
        os.close(fd)


def hash_fd_under_dir(dir_fd: int, name: str, label: str) -> tuple[str, int]:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid not in (0, EUID) or (st.st_mode & 0o022) != 0:
            raise SystemExit(f"error: {label} ({name}) failed regular/ownership/mode checks")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
        return h.hexdigest(), total
    finally:
        os.close(fd)


repo_root = abs_canonical(pathlib.Path(repo_root_s), "repo_root")
out_dir = abs_canonical(pathlib.Path(out_dir_s), "out_dir")
if len(out_dir.parts) < 2:
    raise SystemExit("error: --out-dir must name a directory below /")

helper_src = repo_root / "packaging/darwin-vm/Helper.swift"
entitlements = repo_root / "packaging/darwin-vm/Virtualization.entitlements"
helper_src_bytes, helper_src_sha256, _, helper_src_dev, helper_src_ino = read_and_hash_regular(
    helper_src, "Helper.swift"
)
entitlements_bytes, entitlements_sha256, _, entitlements_dev, entitlements_ino = read_and_hash_regular(
    entitlements, "Virtualization.entitlements"
)
cargo_toml_bytes, _, _, _, _ = read_and_hash_regular(
    repo_root / "crates/mars/Cargo.toml", "crates/mars/Cargo.toml"
)
_, flake_lock_sha256, _, _, _ = read_and_hash_regular(repo_root / "flake.lock", "flake.lock")
_, cargo_lock_sha256, _, _, _ = read_and_hash_regular(repo_root / "Cargo.lock", "Cargo.lock")

m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_toml_bytes.decode("utf-8"))
if not m_ver:
    raise SystemExit("error: package version missing from crates/mars/Cargo.toml")
package_version = m_ver.group(1)

source_revision = subprocess.check_output(["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True).strip()
if not re.fullmatch(r"[0-9a-f]{40}", source_revision):
    raise SystemExit(f"error: invalid Git HEAD revision '{source_revision}'")
git_status = subprocess.check_output(["git", "-C", str(repo_root), "status", "--porcelain"], text=True).strip()
if not git_status:
    source_state = "clean"
else:
    if not allow_dirty:
        raise SystemExit("error: refusing helper release build from dirty Git worktree")
    source_state = "dirty"

sdk_path = subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
sdk_version = subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-version"], text=True).strip()
swiftc_bin = subprocess.check_output(["xcrun", "--sdk", "macosx", "--find", "swiftc"], text=True).strip()
swift_version = subprocess.check_output([swiftc_bin, "--version"], text=True).splitlines()[0].strip()
try:
    xcode_version = " ".join(
        subprocess.check_output(["xcodebuild", "-version"], text=True, stderr=subprocess.DEVNULL).split()
    )
except Exception:
    xcode_version = "CommandLineTools"

parent_fd = open_protected_dir_chain(out_dir.parent, "--out-dir parent")
stage_name: str | None = None
inputs_name: str | None = None
stage_fd = -1
try:
    try:
        os.lstat(out_dir.name, dir_fd=parent_fd)
    except FileNotFoundError:
        pass
    else:
        raise SystemExit(f"error: refusing to overwrite pre-existing --out-dir {out_dir}")

    # Materialize the exact hashed Helper.swift and entitlements bytes inside a
    # private 0700 directory so swiftc and codesign consume ONLY verified bytes.
    inputs_name = f".helper-inputs-{secrets.token_hex(8)}"
    os.mkdir(inputs_name, 0o700, dir_fd=parent_fd)
    inputs_fd = os.open(
        inputs_name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=parent_fd,
    )
    try:
        for fname, payload in (
            ("Helper.swift", helper_src_bytes),
            ("Virtualization.entitlements", entitlements_bytes),
        ):
            ifd = os.open(
                fname,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o400,
                dir_fd=inputs_fd,
            )
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(ifd, view)
                    view = view[written:]
                os.fchmod(ifd, 0o400)
                os.fsync(ifd)
            finally:
                os.close(ifd)
    finally:
        os.close(inputs_fd)
    verified_src_path = out_dir.parent / inputs_name / "Helper.swift"
    verified_entitlements_path = out_dir.parent / inputs_name / "Virtualization.entitlements"

    stage_name = f".helper-stage-{secrets.token_hex(8)}"
    os.mkdir(stage_name, 0o700, dir_fd=parent_fd)
    stage_fd = os.open(
        stage_name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=parent_fd,
    )
    stage_st = os.fstat(stage_fd)
    if stage_st.st_uid != EUID or (stage_st.st_mode & 0o077) != 0:
        raise SystemExit("error: private staging directory failed mode/ownership invariant")
    stage_dev, stage_ino = stage_st.st_dev, stage_st.st_ino
    stage_dir_path = out_dir.parent / stage_name
    staged_bin_path = stage_dir_path / "mars-darwin-vm"

    target_triple = f"{swift_arch}-apple-macos12.0"
    subprocess.run(
        [
            swiftc_bin,
            "-O",
            "-warnings-as-errors",
            "-sdk",
            sdk_path,
            "-target",
            target_triple,
            "-framework",
            "Foundation",
            "-framework",
            "Security",
            "-framework",
            "Virtualization",
            "-o",
            str(staged_bin_path),
            str(verified_src_path),
        ],
        check=True,
    )
    os.chmod(staged_bin_path, 0o755)

    if signing_mode == "adhoc":
        subprocess.run(
            ["codesign", "--force", "--sign", "-", "--entitlements", str(verified_entitlements_path), str(staged_bin_path)],
            check=True,
        )
    else:
        sign_cmd = [
            "codesign",
            "--force",
            "--sign",
            signing_identity,
            "--options",
            "runtime",
            "--timestamp",
            "--entitlements",
            str(verified_entitlements_path),
        ]
        if designated_req:
            sign_cmd.extend(["--requirements", f"=designated => {designated_req}"])
        sign_cmd.append(str(staged_bin_path))
        subprocess.run(sign_cmd, check=True)

    # Confirm checkout inputs remained unchanged across compile and signing.
    _, src_sha_after, _, src_dev_after, src_ino_after = read_and_hash_regular(helper_src, "Helper.swift")
    _, ent_sha_after, _, ent_dev_after, ent_ino_after = read_and_hash_regular(
        entitlements, "Virtualization.entitlements"
    )
    if (src_sha_after, src_dev_after, src_ino_after) != (helper_src_sha256, helper_src_dev, helper_src_ino):
        raise SystemExit("error: Helper.swift changed during compilation")
    if (ent_sha_after, ent_dev_after, ent_ino_after) != (entitlements_sha256, entitlements_dev, entitlements_ino):
        raise SystemExit("error: Virtualization.entitlements changed during signing")

    subprocess.run(["codesign", "--verify", "--strict", "--verbose=2", str(staged_bin_path)], check=True)

    ent_xml = subprocess.check_output(
        ["codesign", "-d", "--entitlements", "-", "--xml", str(staged_bin_path)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    try:
        entitlements_dict = plistlib.loads(ent_xml.encode("utf-8"))
    except Exception as exc:
        raise SystemExit(f"error: failed to parse signed helper entitlements plist: {exc}") from exc
    if (
        not isinstance(entitlements_dict, dict)
        or entitlements_dict.get("com.apple.security.virtualization") is not True
    ):
        raise SystemExit(
            "error: signed helper lacks com.apple.security.virtualization=true entitlement"
        )
    if "com.apple.vm.networking" in entitlements_dict:
        raise SystemExit("error: forbidden com.apple.vm.networking entitlement detected")

    codesign_proc = subprocess.run(
        ["codesign", "-dvvv", str(staged_bin_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    cs_info = codesign_proc.stdout + "\n" + codesign_proc.stderr
    m_cd = re.search(r"(?m)^CDHash=([0-9a-fA-F]+)$", cs_info)
    if not m_cd:
        raise SystemExit("error: could not extract CDHash from codesign output")
    cdhash = m_cd.group(1).lower()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", cdhash):
        raise SystemExit(f"error: unexpected CDHash length/format from codesign: {cdhash!r}")

    m_team = re.search(r"(?m)^TeamIdentifier=(.+)$", cs_info)
    team_id = m_team.group(1).strip() if m_team else ""
    if team_id == "not set":
        team_id = ""
    if signing_mode == "adhoc":
        if team_id:
            raise SystemExit(f"error: ad-hoc signed helper unexpectedly reported TeamIdentifier={team_id}")
    else:
        if not team_id:
            raise SystemExit("error: developer-id signed helper missing TeamIdentifier")
        if expected_team_id and team_id != expected_team_id:
            raise SystemExit(f"error: TeamIdentifier '{team_id}' != expected '{expected_team_id}'")

    dr_proc = subprocess.run(["codesign", "-d", "-r-", str(staged_bin_path)], capture_output=True, text=True)
    m_dr = re.search(r"(?m)^designated => (.+)$", dr_proc.stdout)
    parsed_dr = m_dr.group(1).strip() if m_dr else ""

    # Verify retained stage_fd and parent entry still match the exact original staging directory.
    cur_stage_st = os.fstat(stage_fd)
    entry_stage_st = os.lstat(stage_name, dir_fd=parent_fd)
    if (
        (cur_stage_st.st_dev, cur_stage_st.st_ino) != (stage_dev, stage_ino)
        or (entry_stage_st.st_dev, entry_stage_st.st_ino) != (stage_dev, stage_ino)
        or cur_stage_st.st_uid != EUID
        or (cur_stage_st.st_mode & 0o077) != 0
    ):
        raise SystemExit("error: staging directory identity or permissions drifted during build")

    helper_sha256, helper_size = hash_fd_under_dir(stage_fd, "mars-darwin-vm", "staged helper")
    receipt = {
        "schema_version": 1,
        "builder_role": "helper_builder",
        "architecture": manifest_arch,
        "package_version": package_version,
        "source_revision": source_revision,
        "source_state": source_state,
        "flake_lock_sha256": flake_lock_sha256,
        "cargo_lock_sha256": cargo_lock_sha256,
        "relative_path": "libexec/mars-darwin-vm",
        "sha256": helper_sha256,
        "size_bytes": helper_size,
        "min_macos_version": "12.0",
        "signing_mode": "developer_id" if signing_mode == "developer-id" else "ad_hoc",
        "cdhash_hex": cdhash,
        "virtualization_entitlement": True,
        "source_sha256": helper_src_sha256,
        "entitlements_sha256": entitlements_sha256,
        "xcode_version": xcode_version,
        "macos_sdk_version": sdk_version,
        "swift_version": swift_version,
    }
    if team_id:
        receipt["team_id"] = team_id
    if parsed_dr:
        receipt["designated_requirement"] = parsed_dr

    receipt_bytes = (
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    receipt_sha256 = hashlib.sha256(receipt_bytes).hexdigest()

    rfd = os.open(
        "helper-build-receipt.json",
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o644,
        dir_fd=stage_fd,
    )
    try:
        view = memoryview(receipt_bytes)
        while view:
            written = os.write(rfd, view)
            view = view[written:]
        os.fchmod(rfd, 0o644)
        os.fsync(rfd)
    finally:
        os.close(rfd)

    bfd = os.open("mars-darwin-vm", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=stage_fd)
    try:
        os.fsync(bfd)
    finally:
        os.close(bfd)

    os.fchmod(stage_fd, 0o755)
    os.fsync(stage_fd)

    # Revalidate staging entry against the continuously retained stage_fd right before publish.
    pre_pub_stage_st = os.fstat(stage_fd)
    pre_pub_entry_st = os.lstat(stage_name, dir_fd=parent_fd)
    if (
        (pre_pub_stage_st.st_dev, pre_pub_stage_st.st_ino) != (stage_dev, stage_ino)
        or (pre_pub_entry_st.st_dev, pre_pub_entry_st.st_ino) != (stage_dev, stage_ino)
    ):
        raise SystemExit("error: staging directory identity drifted immediately before publish")

    # Exclusive atomic publish bound to retained parent_fd while stage_fd stays open.
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    renameatx_np = libc.renameatx_np
    renameatx_np.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameatx_np.restype = ctypes.c_int
    rc = renameatx_np(
        parent_fd,
        os.fsencode(stage_name),
        parent_fd,
        os.fsencode(out_dir.name),
        RENAME_EXCL,
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise SystemExit(f"error: exclusive atomic publish of {out_dir} failed (errno={err})")
    os.fsync(parent_fd)
    stage_name = None

    # Compare published directory directly against live retained stage_fd and verify BOTH files.
    pub_fd = os.open(
        out_dir.name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=parent_fd,
    )
    try:
        pub_st = os.fstat(pub_fd)
        live_stage_st = os.fstat(stage_fd)
        if (
            (pub_st.st_dev, pub_st.st_ino) != (live_stage_st.st_dev, live_stage_st.st_ino)
            or (pub_st.st_dev, pub_st.st_ino) != (stage_dev, stage_ino)
        ):
            raise SystemExit("error: published helper directory identity does not match retained staging descriptor")
        pub_bin_sha, pub_bin_sz = hash_fd_under_dir(pub_fd, "mars-darwin-vm", "published helper")
        pub_rec_sha, pub_rec_sz = hash_fd_under_dir(pub_fd, "helper-build-receipt.json", "published receipt")
        if pub_bin_sha != helper_sha256 or pub_bin_sz != helper_size:
            raise SystemExit("error: published helper binary digest/size mismatch")
        if pub_rec_sha != receipt_sha256 or pub_rec_sz != len(receipt_bytes):
            raise SystemExit("error: published helper receipt digest/size mismatch")
    finally:
        os.close(pub_fd)

    helper_bin_final = out_dir / "mars-darwin-vm"
    if run_preflight:
        subprocess.run([str(helper_bin_final), "--version"], check=True)
        subprocess.run([str(helper_bin_final), "--preflight-json"], check=True)

    print(
        f"Built and verified helper: {helper_bin_final} "
        f"(sha256={helper_sha256}, cdhash={cdhash}, state={source_state})"
    )
finally:
    if stage_fd >= 0:
        os.close(stage_fd)
    if inputs_name is not None:
        leftover_in = out_dir.parent / inputs_name
        if leftover_in.exists():
            shutil.rmtree(leftover_in, ignore_errors=True)
    if stage_name is not None:
        leftover = out_dir.parent / stage_name
        if leftover.exists():
            shutil.rmtree(leftover, ignore_errors=True)
    os.close(parent_fd)
PY
