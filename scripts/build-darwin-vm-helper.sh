#!/usr/bin/env bash
# Build and sign the dedicated macOS Virtualization.framework Swift helper outside Cargo.
# Enforces the macOS 12.0 deployment floor, clean-source provenance, descriptor-bound
# protected staging, virtualization entitlement, exclusive atomic directory publication,
# and post-publication digest verification of both binary and receipt.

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
    if [[ -n "$SIGNING_IDENTITY" || -n "$EXPECTED_TEAM_ID" ]]; then
      echo "--signing-mode adhoc refuses --identity and --team-id" >&2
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
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
HELPER_SRC="${REPO_ROOT}/packaging/darwin-vm/Helper.swift"
ENTITLEMENTS="${REPO_ROOT}/packaging/darwin-vm/Virtualization.entitlements"

test -f "$HELPER_SRC" && test ! -L "$HELPER_SRC"
test -f "$ENTITLEMENTS" && test ! -L "$ENTITLEMENTS"

# Verify source revision, cleanliness, package version, and lockfile hashes.
SOURCE_REVISION="$(git -C "$REPO_ROOT" rev-parse HEAD)"
if [[ ! "$SOURCE_REVISION" =~ ^[0-9a-f]{40}$ ]]; then
  echo "error: invalid Git HEAD revision '$SOURCE_REVISION'" >&2
  exit 1
fi
GIT_STATUS="$(git -C "$REPO_ROOT" status --porcelain)"
if [[ -z "$GIT_STATUS" ]]; then
  SOURCE_STATE="clean"
else
  if [[ "$ALLOW_DIRTY_LOCAL" -ne 1 ]]; then
    echo "error: refusing helper release build from dirty Git worktree" >&2
    exit 1
  fi
  SOURCE_STATE="dirty"
fi

PACKAGE_VERSION="$(python3 - "$REPO_ROOT/Cargo.toml" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
if not m:
    raise SystemExit("error: package version missing from Cargo.toml")
print(m.group(1))
PY
)"
FLAKE_LOCK_SHA256="$(shasum -a 256 "$REPO_ROOT/flake.lock" | awk '{print $1}')"
CARGO_LOCK_SHA256="$(shasum -a 256 "$REPO_ROOT/Cargo.lock" | awk '{print $1}')"

# Validate complete ancestor chain of --out-dir via descriptor-relative openat,
# refuse symlinked/writable ancestors or any existing destination, and create a
# private 0700 sibling staging directory under the verified parent.
STAGE_INFO="$(python3 - "$OUT_DIR" <<'PY'
import os
import pathlib
import secrets
import stat
import sys

out_raw = pathlib.Path(sys.argv[1])
if not out_raw.is_absolute():
    out_raw = pathlib.Path.cwd() / out_raw
parts = out_raw.parts
if len(parts) < 2 or parts[0] != "/":
    raise SystemExit("error: --out-dir must be an absolute path below /")
for part in parts[1:]:
    if part in ("", ".", ".."):
        raise SystemExit(f"error: --out-dir contains non-canonical component '{part}'")

parent_parts = parts[1:-1]
leaf_name = parts[-1]

dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
try:
    for idx, comp in enumerate(parent_parts):
        is_parent = idx == len(parent_parts) - 1
        next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
        os.close(cur_fd)
        cur_fd = next_fd
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SystemExit(f"error: --out-dir ancestor '{comp}' is not a directory")
        writable = (st.st_mode & 0o022) != 0
        sticky = (st.st_mode & 0o1000) != 0
        if is_parent:
            if writable:
                raise SystemExit(f"error: --out-dir parent '{out_raw.parent}' must not be group/world-writable")
        elif writable and not sticky:
            raise SystemExit(f"error: --out-dir ancestor '{comp}' is group/world-writable without sticky bit")

    # Refuse any existing destination (regular file, symlink, or directory).
    try:
        os.lstat(leaf_name, dir_fd=cur_fd)
    except FileNotFoundError:
        pass
    else:
        raise SystemExit(f"error: refusing to overwrite pre-existing --out-dir {out_raw}")

    stage_name = f".helper-stage-{secrets.token_hex(8)}"
    os.mkdir(stage_name, 0o700, dir_fd=cur_fd)
    print(str(out_raw.parent / stage_name))
finally:
    os.close(cur_fd)
PY
)"
STAGE_DIR="$STAGE_INFO"
cleanup() {
  if [[ -n "${STAGE_DIR:-}" && -d "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR"
  fi
}
trap cleanup EXIT

STAGED_BIN="${STAGE_DIR}/mars-darwin-vm"
STAGED_RECEIPT="${STAGE_DIR}/helper-build-receipt.json"

SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
SDK_VERSION="$(xcrun --sdk macosx --show-sdk-version)"
SWIFTC_BIN="$(xcrun --sdk macosx --find swiftc)"
SWIFT_VERSION="$("$SWIFTC_BIN" --version | head -n 1)"
XCODE_VERSION="$(xcodebuild -version 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || echo "CommandLineTools")"

TARGET_TRIPLE="${SWIFT_ARCH}-apple-macos12.0"

"$SWIFTC_BIN" \
  -O \
  -warnings-as-errors \
  -sdk "$SDK_PATH" \
  -target "$TARGET_TRIPLE" \
  -framework Foundation \
  -framework Security \
  -framework Virtualization \
  -o "$STAGED_BIN" \
  "$HELPER_SRC"

chmod 0755 "$STAGED_BIN"

if [[ "$SIGNING_MODE" == "adhoc" ]]; then
  codesign \
    --force \
    --sign - \
    --entitlements "$ENTITLEMENTS" \
    "$STAGED_BIN"
else
  SIGN_ARGS=(
    --force
    --sign "$SIGNING_IDENTITY"
    --options runtime
    --timestamp
    --entitlements "$ENTITLEMENTS"
  )
  if [[ -n "$DESIGNATED_REQUIREMENT" ]]; then
    SIGN_ARGS+=(--requirements "=designated => ${DESIGNATED_REQUIREMENT}")
  fi
  codesign "${SIGN_ARGS[@]}" "$STAGED_BIN"
fi

codesign --verify --strict --verbose=2 "$STAGED_BIN"

ENT_XML="$(codesign -d --entitlements - --xml "$STAGED_BIN" 2>/dev/null)"
grep -q '<key>com.apple.security.virtualization</key>' <<<"$ENT_XML"
if grep -q '<key>com.apple.vm.networking</key>' <<<"$ENT_XML"; then
  echo "error: forbidden com.apple.vm.networking entitlement detected" >&2
  exit 1
fi

CODESIGN_INFO="$(codesign -dvv "$STAGED_BIN" 2>&1)"
CDHASH="$(awk -F= '/^CDHash=/{print tolower($2); exit}' <<<"$CODESIGN_INFO")"
TEAM_ID="$(awk -F= '/^TeamIdentifier=/{print $2; exit}' <<<"$CODESIGN_INFO")"
if [[ "$TEAM_ID" == "not set" ]]; then
  TEAM_ID=""
fi

if [[ "$SIGNING_MODE" == "adhoc" ]]; then
  if [[ -n "$TEAM_ID" ]]; then
    echo "error: ad-hoc signed helper unexpectedly reported TeamIdentifier=$TEAM_ID" >&2
    exit 1
  fi
else
  if [[ -z "$TEAM_ID" ]]; then
    echo "error: developer-id signed helper missing TeamIdentifier" >&2
    exit 1
  fi
  if [[ -n "$EXPECTED_TEAM_ID" && "$TEAM_ID" != "$EXPECTED_TEAM_ID" ]]; then
    echo "error: TeamIdentifier '$TEAM_ID' does not match expected '$EXPECTED_TEAM_ID'" >&2
    exit 1
  fi
fi

if [[ -z "$CDHASH" ]]; then
  echo "error: could not extract CDHash from codesign output" >&2
  exit 1
fi

DR_OUTPUT="$(codesign -d -r- "$STAGED_BIN" 2>/dev/null || true)"
PARSED_DR="$(sed -n 's/^designated => //p' <<<"$DR_OUTPUT" | head -n 1)"

HELPER_SHA256="$(shasum -a 256 "$STAGED_BIN" | awk '{print $1}')"
HELPER_SRC_SHA256="$(shasum -a 256 "$HELPER_SRC" | awk '{print $1}')"
ENTITLEMENTS_SHA256="$(shasum -a 256 "$ENTITLEMENTS" | awk '{print $1}')"
HELPER_SIZE="$(stat -f '%z' "$STAGED_BIN")"

# Write receipt, fsync all staged files + staging dir, exclusively & atomically
# publish the complete directory via Darwin renameatx_np(RENAME_EXCL), fsync
# parent, and re-verify BOTH published binary and receipt via O_NOFOLLOW.
python3 - \
  "$STAGE_DIR" \
  "$OUT_DIR" \
  "$MANIFEST_ARCH" \
  "$SIGNING_MODE" \
  "$PACKAGE_VERSION" \
  "$SOURCE_REVISION" \
  "$SOURCE_STATE" \
  "$FLAKE_LOCK_SHA256" \
  "$CARGO_LOCK_SHA256" \
  "$HELPER_SHA256" \
  "$HELPER_SIZE" \
  "$CDHASH" \
  "$TEAM_ID" \
  "$PARSED_DR" \
  "$HELPER_SRC_SHA256" \
  "$ENTITLEMENTS_SHA256" \
  "$XCODE_VERSION" \
  "$SDK_VERSION" \
  "$SWIFT_VERSION" <<'PY'
import ctypes
import hashlib
import json
import os
import pathlib
import stat
import sys

RENAME_EXCL = 0x00000004

(
    stage_dir_s,
    out_dir_s,
    arch,
    signing_mode,
    package_version,
    source_revision,
    source_state,
    flake_lock_sha256,
    cargo_lock_sha256,
    helper_sha256,
    helper_size_s,
    cdhash,
    team_id,
    designated_req,
    src_sha256,
    entitlements_sha256,
    xcode_version,
    sdk_version,
    swift_version,
) = sys.argv[1:]

helper_size = int(helper_size_s)
stage_dir = pathlib.Path(stage_dir_s)
out_dir = pathlib.Path(out_dir_s)
if not out_dir.is_absolute():
    out_dir = pathlib.Path.cwd() / out_dir

receipt = {
    "schema_version": 1,
    "builder_role": "helper_builder",
    "architecture": arch,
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
    "source_sha256": src_sha256,
    "entitlements_sha256": entitlements_sha256,
    "xcode_version": xcode_version,
    "macos_sdk_version": sdk_version,
    "swift_version": swift_version,
}
if team_id:
    receipt["team_id"] = team_id
if designated_req:
    receipt["designated_requirement"] = designated_req

receipt_bytes = (
    json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
).encode("utf-8")
receipt_sha256 = hashlib.sha256(receipt_bytes).hexdigest()


def open_protected_dir_chain(path: pathlib.Path) -> int:
    parts = path.parts
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for idx, comp in enumerate(parts[1:]):
            is_leaf = idx == len(parts) - 2
            next_fd = os.open(comp, flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise SystemExit(f"error: ancestor '{comp}' is not a directory")
            writable = (st.st_mode & 0o022) != 0
            sticky = (st.st_mode & 0o1000) != 0
            if is_leaf and writable:
                raise SystemExit(f"error: parent '{path}' must not be group/world-writable")
            if not is_leaf and writable and not sticky:
                raise SystemExit(f"error: ancestor '{comp}' is group/world-writable without sticky bit")
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def verify_file_under_dir(dir_fd: int, name: str, expected_sha: str, expected_size: int) -> None:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise SystemExit(f"error: published {name} is not a single-link regular file")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
        if total != expected_size or h.hexdigest() != expected_sha:
            raise SystemExit(f"error: published {name} digest/size verification failed")
    finally:
        os.close(fd)


parent_fd = open_protected_dir_chain(out_dir.parent)
try:
    stage_fd = os.open(stage_dir.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        # Write and fsync receipt inside private staging directory.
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
            os.fsync(rfd)
        finally:
            os.close(rfd)

        # Fsync the signed helper executable as well.
        bfd = os.open("mars-darwin-vm", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=stage_fd)
        try:
            os.fsync(bfd)
        finally:
            os.close(bfd)

        os.fchmod(stage_fd, 0o755)
        os.fsync(stage_fd)
    finally:
        os.close(stage_fd)

    # Atomic, exclusive directory publish via Darwin renameatx_np(..., RENAME_EXCL).
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    renameatx_np = libc.renameatx_np
    renameatx_np.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameatx_np.restype = ctypes.c_int
    rc = renameatx_np(
        parent_fd,
        os.fsencode(stage_dir.name),
        parent_fd,
        os.fsencode(out_dir.name),
        RENAME_EXCL,
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise SystemExit(f"error: exclusive atomic publish of {out_dir} failed (errno={err})")
    os.fsync(parent_fd)

    # Verify BOTH published artifacts under the published directory descriptor.
    pub_fd = os.open(out_dir.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        verify_file_under_dir(pub_fd, "mars-darwin-vm", helper_sha256, helper_size)
        verify_file_under_dir(pub_fd, "helper-build-receipt.json", receipt_sha256, len(receipt_bytes))
    finally:
        os.close(pub_fd)
finally:
    os.close(parent_fd)
PY

# Publication succeeded; prevent trap from touching published output.
STAGE_DIR=""
HELPER_BIN="${OUT_DIR}/mars-darwin-vm"

if [[ "$RUN_PREFLIGHT" -eq 1 ]]; then
  "$HELPER_BIN" --version
  "$HELPER_BIN" --preflight-json
fi

echo "Built and verified helper: $HELPER_BIN (sha256=$HELPER_SHA256, cdhash=$CDHASH, state=$SOURCE_STATE)"
