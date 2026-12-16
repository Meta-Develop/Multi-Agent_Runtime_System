#!/usr/bin/env bash
# Assemble a clean-source generation bundle and canonical release manifest for
# /Library/Application Support/MARS/VM/generations/<manifest-sha256>/.
#
# Refuses dirty or unknown source states, architecture mismatches, symlinks,
# missing provenance inputs, or rootfs images >= 5 GiB.

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: assemble-darwin-vm-release.sh \
  --arch <aarch64|x86_64> \
  --repo-root <DIR> \
  --host-mars <FILE> \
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

[[ -n "$ARCH" && -n "$REPO_ROOT" && -n "$HOST_MARS" && -n "$HELPER_BIN" && -n "$HELPER_RECEIPT" && -n "$IMAGE_DIR" && -n "$OUT_DIR" && -n "$RUST_VERSION" ]] || usage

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

mkdir -p "$OUT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" - \
  "$ARCH" \
  "$REPO_ROOT" \
  "$HOST_MARS" \
  "$HELPER_BIN" \
  "$HELPER_RECEIPT" \
  "$IMAGE_DIR" \
  "$OUT_DIR" \
  "$RUST_VERSION" \
  "$INSTALLER" \
  "$INSTALLER_NOTARIZED" <<'PY'
import hashlib
import json
import pathlib
import re
import shutil
import stat
import subprocess
import sys

MAX_ROOTFS_BYTES = 5 * 1024 * 1024 * 1024

(
    arch,
    repo_root_s,
    host_mars_s,
    helper_bin_s,
    helper_receipt_s,
    image_dir_s,
    out_dir_s,
    rust_version,
    installer_s,
    installer_notarized_s,
) = sys.argv[1:]

repo_root = pathlib.Path(repo_root_s).resolve(strict=True)
host_mars = pathlib.Path(host_mars_s)
helper_bin = pathlib.Path(helper_bin_s)
helper_receipt_path = pathlib.Path(helper_receipt_s)
image_dir = pathlib.Path(image_dir_s)
out_dir = pathlib.Path(out_dir_s).resolve()


def require_regular(path: pathlib.Path, label: str) -> pathlib.Path:
    meta = path.lstat()
    if stat.S_ISLNK(meta.st_mode) or not stat.S_ISREG(meta.st_mode):
        raise SystemExit(f"error: {label} ({path}) must be a regular non-symlink file")
    if meta.st_size <= 0:
        raise SystemExit(f"error: {label} ({path}) must be non-empty")
    return path


def sha256_file(path: pathlib.Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def canonical_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


# 1. Verify clean Git source revision.
git_status = subprocess.check_output(
    ["git", "-C", str(repo_root), "status", "--porcelain"], text=True
).strip()
if git_status:
    raise SystemExit("error: refusing assembly from a dirty Git worktree")

source_revision = subprocess.check_output(
    ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True
).strip()
if not re.fullmatch(r"[0-9a-f]{40}", source_revision):
    raise SystemExit(f"error: invalid Git HEAD revision '{source_revision}'")

cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_toml)
if not m:
    raise SystemExit("error: unable to read package version from Cargo.toml")
package_version = m.group(1)

flake_lock_sha, _ = sha256_file(require_regular(repo_root / "flake.lock", "flake.lock"))
cargo_lock_sha, _ = sha256_file(require_regular(repo_root / "Cargo.lock", "Cargo.lock"))

# 2. Verify host binary and helper receipt match on-disk bytes.
host_sha, host_size = sha256_file(require_regular(host_mars, "host_mars"))
helper_sha, helper_size = sha256_file(require_regular(helper_bin, "helper_bin"))
helper_receipt = json.loads(require_regular(helper_receipt_path, "helper_receipt").read_text(encoding="utf-8"))

if helper_receipt.get("architecture") != arch:
    raise SystemExit(f"error: helper receipt architecture mismatch ({helper_receipt.get('architecture')} != {arch})")
if helper_receipt.get("sha256") != helper_sha or helper_receipt.get("size_bytes") != helper_size:
    raise SystemExit("error: helper binary bytes do not match helper-build-receipt.json")
if not helper_receipt.get("virtualization_entitlement"):
    raise SystemExit("error: helper receipt lacks virtualization_entitlement=true")

# 3. Verify Linux guest image receipt and artifacts.
expected_kernel = "Image" if arch == "aarch64" else "vmlinuz"
expected_nix_system = f"{arch}-linux"
image_receipt_path = require_regular(image_dir / "image-receipt.json", "image-receipt.json")
image_receipt_sha, _ = sha256_file(image_receipt_path)
image_receipt = json.loads(image_receipt_path.read_text(encoding="utf-8"))

if image_receipt.get("source_state") != "clean":
    raise SystemExit(f"error: guest image source_state is not clean ({image_receipt.get('source_state')})")
if image_receipt.get("source_revision") != source_revision:
    raise SystemExit("error: guest image source_revision does not match repository HEAD")
if image_receipt.get("nix_system") != expected_nix_system:
    raise SystemExit(f"error: guest image nix_system mismatch ({image_receipt.get('nix_system')} != {expected_nix_system})")

kernel_path = require_regular(image_dir / "guest" / expected_kernel, "guest kernel")
initrd_path = require_regular(image_dir / "guest" / "initrd.img", "guest initrd")
rootfs_path = require_regular(image_dir / "guest" / "rootfs.ext4", "guest rootfs")

kernel_sha, kernel_size = sha256_file(kernel_path)
initrd_sha, initrd_size = sha256_file(initrd_path)
rootfs_sha, rootfs_size = sha256_file(rootfs_path)

if rootfs_size >= MAX_ROOTFS_BYTES:
    raise SystemExit(f"error: rootfs.ext4 size {rootfs_size} meets or exceeds 5 GiB limit")

if image_receipt["kernel"]["sha256"] != kernel_sha or image_receipt["initrd"]["sha256"] != initrd_sha or image_receipt["rootfs"]["expanded_sha256"] != rootfs_sha:
    raise SystemExit("error: guest image artifact hashes do not match image-receipt.json")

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
    inst_path = require_regular(pathlib.Path(installer_s), "installer")
    inst_sha, inst_size = sha256_file(inst_path)
    manifest["installer"] = {
        "filename": inst_path.name,
        "sha256": inst_sha,
        "size_bytes": inst_size,
        "notarized": installer_notarized_s == "1",
        "stapled": installer_notarized_s == "1",
    }

manifest_bytes = canonical_bytes(manifest)
manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

gen_dir = out_dir / "generations" / manifest_sha256
if gen_dir.exists():
    raise SystemExit(f"error: refusing to overwrite existing generation directory {gen_dir}")

(gen_dir / "bin").mkdir(parents=True)
(gen_dir / "libexec").mkdir(parents=True)
(gen_dir / "guest").mkdir(parents=True)

shutil.copyfile(host_mars, gen_dir / "bin/mars")
(gen_dir / "bin/mars").chmod(0o755)
shutil.copyfile(helper_bin, gen_dir / "libexec/mars-darwin-vm")
(gen_dir / "libexec/mars-darwin-vm").chmod(0o755)
shutil.copyfile(kernel_path, gen_dir / f"guest/{expected_kernel}")
(gen_dir / f"guest/{expected_kernel}").chmod(0o644)
shutil.copyfile(initrd_path, gen_dir / "guest/initrd.img")
(gen_dir / "guest/initrd.img").chmod(0o644)
shutil.copyfile(rootfs_path, gen_dir / "guest/rootfs.ext4")
(gen_dir / "guest/rootfs.ext4").chmod(0o644)

manifest_file = gen_dir / "darwin-vm-manifest.unsigned.json"
manifest_file.write_bytes(manifest_bytes + b"\n")
manifest_file.chmod(0o644)

(gen_dir / "manifest.sha256").write_text(f"{manifest_sha256}\n", encoding="utf-8")
(gen_dir / "manifest.sha256").chmod(0o644)

print(f"Assembled clean generation: {gen_dir}")
print(f"manifest_sha256={manifest_sha256}")
PY
