#!/usr/bin/env bash
# Assemble a clean-source generation bundle and canonical UTF-8 release manifest
# for /Library/Application Support/MARS/VM/generations/<manifest-sha256>/.
#
# Requires clean native-builder receipts for host mars, Swift helper, and Linux
# guest image, enforces descriptor-bound copy + post-stage verification, rejects
# symlink ancestors or dirty/mismatched provenance, and publishes atomically.

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: assemble-darwin-vm-release.sh \
  --arch <aarch64|x86_64> \
  --repo-root <DIR> \
  --host-mars <FILE> \
  --host-receipt <JSON> \
  --helper-bin <FILE> \
  --helper-receipt <JSON> \
  --image-dir <DIR> \
  --out-dir <DIR> \
  --rust-version <VERSION> \
  [--installer <FILE> --installer-notarized-stapled]
EOF
  exit 64
}

ARCH=""
REPO_ROOT=""
HOST_MARS=""
HOST_RECEIPT=""
HELPER_BIN=""
HELPER_RECEIPT=""
IMAGE_DIR=""
OUT_DIR=""
RUST_VERSION=""
INSTALLER=""
INSTALLER_NOTARIZED=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:-}"
      shift 2
      ;;
    --repo-root)
      REPO_ROOT="${2:-}"
      shift 2
      ;;
    --host-mars)
      HOST_MARS="${2:-}"
      shift 2
      ;;
    --host-receipt)
      HOST_RECEIPT="${2:-}"
      shift 2
      ;;
    --helper-bin)
      HELPER_BIN="${2:-}"
      shift 2
      ;;
    --helper-receipt)
      HELPER_RECEIPT="${2:-}"
      shift 2
      ;;
    --image-dir)
      IMAGE_DIR="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --rust-version)
      RUST_VERSION="${2:-}"
      shift 2
      ;;
    --installer)
      INSTALLER="${2:-}"
      shift 2
      ;;
    --installer-notarized-stapled)
      INSTALLER_NOTARIZED=1
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage
      ;;
  esac
done

[[ -n "$ARCH" && -n "$REPO_ROOT" && -n "$HOST_MARS" && -n "$HOST_RECEIPT" && -n "$HELPER_BIN" && -n "$HELPER_RECEIPT" && -n "$IMAGE_DIR" && -n "$OUT_DIR" && -n "$RUST_VERSION" ]] || usage

if [[ "$ARCH" == "arm64" ]]; then
  ARCH="aarch64"
fi
if [[ "$ARCH" != "aarch64" && "$ARCH" != "x86_64" ]]; then
  echo "unsupported --arch: $ARCH" >&2
  exit 64
fi

if [[ -n "$INSTALLER" && "$INSTALLER_NOTARIZED" -ne 1 ]]; then
  echo "--installer requires --installer-notarized-stapled confirmation" >&2
  exit 64
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" - \
  "$ARCH" \
  "$REPO_ROOT" \
  "$HOST_MARS" \
  "$HOST_RECEIPT" \
  "$HELPER_BIN" \
  "$HELPER_RECEIPT" \
  "$IMAGE_DIR" \
  "$OUT_DIR" \
  "$RUST_VERSION" \
  "$INSTALLER" \
  "$INSTALLER_NOTARIZED" <<'PY'
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile

MAX_ROOTFS_BYTES = 5 * 1024 * 1024 * 1024
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
IS_POSIX = os.name == "posix"

(
    arch,
    repo_root_s,
    host_mars_s,
    host_receipt_s,
    helper_bin_s,
    helper_receipt_s,
    image_dir_s,
    out_dir_s,
    rust_version,
    installer_s,
    installer_notarized_s,
) = sys.argv[1:]


def verify_no_symlink_components(path: pathlib.Path, label: str, allow_missing_leaf: bool = False) -> pathlib.Path:
    if not path.is_absolute():
        path = pathlib.Path.cwd() / path
    parts = path.parts
    if not parts:
        raise SystemExit(f"error: {label} path is empty")
    cursor = pathlib.Path(parts[0])
    for idx, part in enumerate(parts[1:], start=1):
        if part in (".", ".."):
            raise SystemExit(f"error: {label} contains non-canonical component '{part}'")
        cursor = cursor / part
        is_leaf = idx == len(parts) - 1
        if not cursor.exists() and not cursor.is_symlink():
            if allow_missing_leaf and is_leaf:
                continue
            raise SystemExit(f"error: {label} path missing component {cursor}")
        meta = cursor.lstat()
        if stat.S_ISLNK(meta.st_mode):
            raise SystemExit(f"error: {label} traverses symbolic link {cursor}")
        if not is_leaf and not stat.S_ISDIR(meta.st_mode):
            raise SystemExit(f"error: {label} ancestor {cursor} is not a directory")
    return path


def open_regular_nofollow(path: pathlib.Path, label: str, require_exec: bool = False) -> tuple[int, os.stat_result]:
    verify_no_symlink_components(path, label)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"error: {label} ({path}) is not a regular file")
        if st.st_size <= 0:
            raise SystemExit(f"error: {label} ({path}) must be non-empty")
        if IS_POSIX and st.st_nlink != 1:
            raise SystemExit(f"error: {label} ({path}) must have a single hard link")
        if require_exec and IS_POSIX and (st.st_mode & 0o111) == 0:
            raise SystemExit(f"error: {label} ({path}) is not executable")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def read_regular_bytes(path: pathlib.Path, label: str, max_bytes: int = 4 * 1024 * 1024) -> tuple[bytes, str, int]:
    fd, st = open_regular_nofollow(path, label)
    try:
        if st.st_size > max_bytes:
            raise SystemExit(f"error: {label} ({path}) exceeds max read size {max_bytes}")
        chunks = []
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SystemExit(f"error: {label} ({path}) grew past max read size {max_bytes}")
            h.update(chunk)
            chunks.append(chunk)
        return b"".join(chunks), h.hexdigest(), total
    finally:
        os.close(fd)


def hash_regular_nofollow(path: pathlib.Path, label: str, max_bytes: int) -> tuple[str, int]:
    fd, st = open_regular_nofollow(path, label)
    try:
        if st.st_size > max_bytes:
            raise SystemExit(f"error: {label} ({path}) exceeds max size {max_bytes}")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SystemExit(f"error: {label} ({path}) grew past max size {max_bytes}")
            h.update(chunk)
        return h.hexdigest(), total
    finally:
        os.close(fd)


def copy_and_hash_from_fd(src_path: pathlib.Path, dst_path: pathlib.Path, mode: int, label: str, require_exec: bool = False) -> tuple[str, int]:
    src_fd, src_st = open_regular_nofollow(src_path, label, require_exec=require_exec)
    try:
        dst_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        dst_fd = os.open(str(dst_path), dst_flags, mode)
        try:
            h = hashlib.sha256()
            copied = 0
            while True:
                chunk = os.read(src_fd, 1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                view = memoryview(chunk)
                while view:
                    written = os.write(dst_fd, view)
                    view = view[written:]
                    copied += written
            os.fsync(dst_fd)
        finally:
            os.close(dst_fd)
        if copied != src_st.st_size:
            raise SystemExit(f"error: {label} changed size during copy ({copied} != {src_st.st_size})")
        if IS_POSIX:
            os.chmod(dst_path, mode)
        digest = h.hexdigest()
        # Re-read staged file from disk to verify exact bytes and size after fsync.
        ver_fd, ver_st = open_regular_nofollow(dst_path, f"staged {label}", require_exec=require_exec)
        try:
            vh = hashlib.sha256()
            vsize = 0
            while True:
                chunk = os.read(ver_fd, 1024 * 1024)
                if not chunk:
                    break
                vh.update(chunk)
                vsize += len(chunk)
            if vsize != copied or vh.hexdigest() != digest:
                raise SystemExit(f"error: staged {label} verification digest mismatch")
        finally:
            os.close(ver_fd)
        return digest, copied
    finally:
        os.close(src_fd)


def fsync_dir(path: pathlib.Path) -> None:
    if not IS_POSIX:
        return
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def canonical_bytes(obj: object) -> bytes:
    # Raw UTF-8 matching Rust serde_json canonical encoding byte-for-byte.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def require_sha64(value: object, label: str) -> str:
    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise SystemExit(f"error: {label} must be 64 lowercase hex characters")
    return value


repo_root = verify_no_symlink_components(pathlib.Path(repo_root_s), "repo_root")
out_dir = verify_no_symlink_components(pathlib.Path(out_dir_s), "out_dir", allow_missing_leaf=True)
out_dir.mkdir(parents=False, exist_ok=True)
generations_root = out_dir / "generations"
if generations_root.is_symlink():
    raise SystemExit(f"error: {generations_root} must not be a symlink")
generations_root.mkdir(exist_ok=True)
verify_no_symlink_components(generations_root, "generations_root")

# 1. Verify clean Git source revision and checkout lockfiles.
git_status = subprocess.check_output(
    ["git", "-C", str(repo_root), "status", "--porcelain"], text=True
).strip()
if git_status:
    raise SystemExit("error: refusing assembly from a dirty Git worktree")

source_revision = subprocess.check_output(
    ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True
).strip()
if not HEX40_RE.fullmatch(source_revision):
    raise SystemExit(f"error: invalid Git HEAD revision '{source_revision}'")

cargo_toml_bytes, _, _ = read_regular_bytes(repo_root / "Cargo.toml", "Cargo.toml")
m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_toml_bytes.decode("utf-8"))
if not m:
    raise SystemExit("error: unable to read package version from Cargo.toml")
package_version = m.group(1)

_, flake_lock_sha, _ = read_regular_bytes(repo_root / "flake.lock", "flake.lock")
_, cargo_lock_sha, _ = read_regular_bytes(repo_root / "Cargo.lock", "Cargo.lock", max_bytes=16 * 1024 * 1024)

# 2. Validate host, helper, and guest native-builder receipts BEFORE staging.
host_receipt_raw, _, _ = read_regular_bytes(pathlib.Path(host_receipt_s), "host_receipt")
host_receipt = json.loads(host_receipt_raw.decode("utf-8"))
if host_receipt.get("source_state") != "clean":
    raise SystemExit(f"error: host receipt source_state is not clean ({host_receipt.get('source_state')})")
if host_receipt.get("source_revision") != source_revision:
    raise SystemExit("error: host receipt source_revision does not match repository HEAD")
if host_receipt.get("package_version") != package_version:
    raise SystemExit("error: host receipt package_version does not match Cargo.toml")
if host_receipt.get("architecture") != arch:
    raise SystemExit(f"error: host receipt architecture mismatch ({host_receipt.get('architecture')} != {arch})")
if host_receipt.get("flake_lock_sha256") != flake_lock_sha or host_receipt.get("cargo_lock_sha256") != cargo_lock_sha:
    raise SystemExit("error: host receipt lockfile hashes do not match checkout")

helper_receipt_raw, _, _ = read_regular_bytes(pathlib.Path(helper_receipt_s), "helper_receipt")
helper_receipt = json.loads(helper_receipt_raw.decode("utf-8"))
if helper_receipt.get("source_state") != "clean":
    raise SystemExit(f"error: helper receipt source_state is not clean ({helper_receipt.get('source_state')})")
if helper_receipt.get("source_revision") != source_revision:
    raise SystemExit("error: helper receipt source_revision does not match repository HEAD")
if helper_receipt.get("package_version") != package_version:
    raise SystemExit("error: helper receipt package_version does not match Cargo.toml")
if helper_receipt.get("architecture") != arch:
    raise SystemExit(f"error: helper receipt architecture mismatch ({helper_receipt.get('architecture')} != {arch})")
if helper_receipt.get("flake_lock_sha256") != flake_lock_sha or helper_receipt.get("cargo_lock_sha256") != cargo_lock_sha:
    raise SystemExit("error: helper receipt lockfile hashes do not match checkout")
if not helper_receipt.get("virtualization_entitlement"):
    raise SystemExit("error: helper receipt lacks virtualization_entitlement=true")
helper_source_sha = require_sha64(helper_receipt.get("source_sha256"), "helper_receipt.source_sha256")
helper_entitlements_sha = require_sha64(helper_receipt.get("entitlements_sha256"), "helper_receipt.entitlements_sha256")

expected_kernel = "Image" if arch == "aarch64" else "vmlinuz"
expected_nix_system = f"{arch}-linux"
image_dir = verify_no_symlink_components(pathlib.Path(image_dir_s), "image_dir")
image_receipt_raw, image_receipt_sha, _ = read_regular_bytes(image_dir / "image-receipt.json", "image-receipt.json")
image_receipt = json.loads(image_receipt_raw.decode("utf-8"))
if image_receipt.get("source_state") != "clean":
    raise SystemExit(f"error: guest image source_state is not clean ({image_receipt.get('source_state')})")
if image_receipt.get("source_revision") != source_revision:
    raise SystemExit("error: guest image source_revision does not match repository HEAD")
if image_receipt.get("package_version") != package_version:
    raise SystemExit("error: guest image package_version does not match Cargo.toml")
if image_receipt.get("nix_system") != expected_nix_system:
    raise SystemExit(f"error: guest image nix_system mismatch ({image_receipt.get('nix_system')} != {expected_nix_system})")
if image_receipt.get("flake_lock_sha256") != flake_lock_sha or image_receipt.get("cargo_lock_sha256") != cargo_lock_sha:
    raise SystemExit("error: guest image lockfile hashes do not match checkout")

# 3. Stage all artifacts atomically from descriptor-bound inputs on the same filesystem.
stage_dir = pathlib.Path(tempfile.mkdtemp(prefix=".stage-", dir=str(generations_root)))
if IS_POSIX:
    os.chmod(stage_dir, 0o700)

try:
    (stage_dir / "bin").mkdir()
    (stage_dir / "libexec").mkdir()
    (stage_dir / "guest").mkdir()

    host_sha, host_size = copy_and_hash_from_fd(
        pathlib.Path(host_mars_s), stage_dir / "bin/mars", 0o755, "host_mars", require_exec=True
    )
    if host_receipt.get("sha256") != host_sha or host_receipt.get("size_bytes") != host_size:
        raise SystemExit("error: host mars bytes do not match host-build-receipt.json")

    helper_sha, helper_size = copy_and_hash_from_fd(
        pathlib.Path(helper_bin_s), stage_dir / "libexec/mars-darwin-vm", 0o755, "helper_bin", require_exec=True
    )
    if helper_receipt.get("sha256") != helper_sha or helper_receipt.get("size_bytes") != helper_size:
        raise SystemExit("error: helper binary bytes do not match helper-build-receipt.json")

    kernel_sha, kernel_size = copy_and_hash_from_fd(
        image_dir / "guest" / expected_kernel, stage_dir / f"guest/{expected_kernel}", 0o644, "guest kernel"
    )
    initrd_sha, initrd_size = copy_and_hash_from_fd(
        image_dir / "guest/initrd.img", stage_dir / "guest/initrd.img", 0o644, "guest initrd"
    )
    rootfs_sha, rootfs_size = copy_and_hash_from_fd(
        image_dir / "guest/rootfs.ext4", stage_dir / "guest/rootfs.ext4", 0o644, "guest rootfs"
    )
    if rootfs_size >= MAX_ROOTFS_BYTES:
        raise SystemExit(f"error: rootfs.ext4 size {rootfs_size} meets or exceeds 5 GiB limit")

    if (
        image_receipt["kernel"]["sha256"] != kernel_sha
        or image_receipt["kernel"]["size_bytes"] != kernel_size
        or image_receipt["initrd"]["sha256"] != initrd_sha
        or image_receipt["initrd"]["size_bytes"] != initrd_size
        or image_receipt["rootfs"]["expanded_sha256"] != rootfs_sha
        or image_receipt["rootfs"]["expanded_bytes"] != rootfs_size
    ):
        raise SystemExit("error: staged guest image artifacts do not match image-receipt.json")

    manifest = {
        "schema_version": 1,
        "architecture": arch,
        "package_version": package_version,
        "source_revision": source_revision,
        "source_state": "clean",
        "flake_lock_sha256": flake_lock_sha,
        "cargo_lock_sha256": cargo_lock_sha,
        "toolchain": {
            "rust_version": rust_version,
            "nix_version": image_receipt.get("nix_version"),
            "xcode_version": helper_receipt["xcode_version"],
            "macos_sdk_version": helper_receipt["macos_sdk_version"],
            "swift_version": helper_receipt["swift_version"],
        },
        "host_mars": {
            "relative_path": "bin/mars",
            "sha256": host_sha,
            "size_bytes": host_size,
        },
        "helper": {
            "relative_path": "libexec/mars-darwin-vm",
            "sha256": helper_sha,
            "size_bytes": helper_size,
            "source_sha256": helper_source_sha,
            "entitlements_sha256": helper_entitlements_sha,
            "min_macos_version": helper_receipt["min_macos_version"],
            "signing_mode": helper_receipt["signing_mode"],
            "cdhash_hex": helper_receipt["cdhash_hex"],
            "virtualization_entitlement": True,
        },
        "guest_image": {
            "nix_system": expected_nix_system,
            "kernel": {
                "relative_path": f"guest/{expected_kernel}",
                "sha256": kernel_sha,
                "size_bytes": kernel_size,
            },
            "initrd": {
                "relative_path": "guest/initrd.img",
                "sha256": initrd_sha,
                "size_bytes": initrd_size,
            },
            "rootfs": {
                "relative_path": "guest/rootfs.ext4",
                "encoded_sha256": rootfs_sha,
                "encoded_bytes": rootfs_size,
                "expanded_sha256": rootfs_sha,
                "expanded_bytes": rootfs_size,
                "filesystem": "ext4",
                "read_only": True,
            },
            "guest_mars_sha256": image_receipt["guest_mars_sha256"],
            "guest_source_manifest_sha256": image_receipt["guest_source_manifest_sha256"],
            "nix_closure_sha256": image_receipt["nix_closure_sha256"],
            "kernel_config_sha256": image_receipt["kernel_config_sha256"],
            "executable_inventory": image_receipt["executable_inventory"],
            "license_provenance_sha256": image_receipt["license_provenance_sha256"],
            "builder_receipt_sha256": image_receipt_sha,
        },
    }

    if helper_receipt.get("team_id"):
        manifest["helper"]["team_id"] = helper_receipt["team_id"]
    if helper_receipt.get("designated_requirement"):
        manifest["helper"]["designated_requirement"] = helper_receipt["designated_requirement"]
    if manifest["toolchain"]["nix_version"] is None:
        del manifest["toolchain"]["nix_version"]

    if installer_s:
        inst_path = pathlib.Path(installer_s)
        inst_sha, inst_size = hash_regular_nofollow(inst_path, "installer", max_bytes=2 * 1024 * 1024 * 1024)
        manifest["installer"] = {
            "filename": inst_path.name,
            "sha256": inst_sha,
            "size_bytes": inst_size,
            "notarized": installer_notarized_s == "1",
            "stapled": installer_notarized_s == "1",
        }

    manifest_bytes = canonical_bytes(manifest)
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    manifest_file = stage_dir / "darwin-vm-manifest.unsigned.json"
    with manifest_file.open("xb") as f:
        f.write(manifest_bytes + b"\n")
        f.flush()
        os.fsync(f.fileno())
    if IS_POSIX:
        os.chmod(manifest_file, 0o644)

    digest_file = stage_dir / "manifest.sha256"
    with digest_file.open("xb") as f:
        f.write(f"{manifest_sha256}\n".encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())
    if IS_POSIX:
        os.chmod(digest_file, 0o644)

    for subdir in (stage_dir / "bin", stage_dir / "libexec", stage_dir / "guest", stage_dir):
        fsync_dir(subdir)
    if IS_POSIX:
        os.chmod(stage_dir, 0o755)

    gen_dir = generations_root / manifest_sha256
    if gen_dir.exists() or gen_dir.is_symlink():
        raise SystemExit(f"error: refusing to overwrite existing generation directory {gen_dir}")

    os.rename(stage_dir, gen_dir)
    fsync_dir(generations_root)
    stage_dir = None

    print(f"Assembled clean generation: {gen_dir}")
    print(f"manifest_sha256={manifest_sha256}")
finally:
    if stage_dir is not None and stage_dir.exists():
        shutil.rmtree(stage_dir, ignore_errors=True)
PY
