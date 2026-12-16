#!/usr/bin/env bash
# Build and sign the dedicated macOS Virtualization.framework Swift helper outside Cargo.
# Enforces the macOS 12.0 deployment floor, clean-source provenance, protected
# staging, virtualization entitlement, and post-signing receipt generation.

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

# Refuse symlink destinations and unsafe pre-existing targets.
if [[ -L "$OUT_DIR" ]]; then
  echo "error: --out-dir must not be a symbolic link" >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
OUT_DIR_REAL="$(cd "$OUT_DIR" && pwd -P)"
if [[ -e "${OUT_DIR_REAL}/mars-darwin-vm" || -L "${OUT_DIR_REAL}/mars-darwin-vm" || -e "${OUT_DIR_REAL}/helper-build-receipt.json" || -L "${OUT_DIR_REAL}/helper-build-receipt.json" ]]; then
  echo "error: refusing to overwrite pre-existing helper outputs in ${OUT_DIR_REAL}" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d "${OUT_DIR_REAL}/.helper-stage.XXXXXX")"
chmod 0700 "$STAGE_DIR"
cleanup() {
  rm -rf "$STAGE_DIR"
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

python3 - "$STAGED_RECEIPT" \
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
import json
import pathlib
import sys

(
    out_path,
    arch,
    signing_mode,
    package_version,
    source_revision,
    source_state,
    flake_lock_sha256,
    cargo_lock_sha256,
    helper_sha256,
    helper_size,
    cdhash,
    team_id,
    designated_req,
    src_sha256,
    entitlements_sha256,
    xcode_version,
    sdk_version,
    swift_version,
) = sys.argv[1:]

receipt = {
    "schema_version": 1,
    "architecture": arch,
    "package_version": package_version,
    "source_revision": source_revision,
    "source_state": source_state,
    "flake_lock_sha256": flake_lock_sha256,
    "cargo_lock_sha256": cargo_lock_sha256,
    "relative_path": "libexec/mars-darwin-vm",
    "sha256": helper_sha256,
    "size_bytes": int(helper_size),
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

pathlib.Path(out_path).write_text(
    json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n",
    encoding="utf-8",
)
PY
chmod 0644 "$STAGED_RECEIPT"

# Publish completed artifacts atomically from private staging into OUT_DIR.
HELPER_BIN="${OUT_DIR_REAL}/mars-darwin-vm"
RECEIPT_PATH="${OUT_DIR_REAL}/helper-build-receipt.json"
mv -n "$STAGED_BIN" "$HELPER_BIN"
mv -n "$STAGED_RECEIPT" "$RECEIPT_PATH"

FINAL_SHA="$(shasum -a 256 "$HELPER_BIN" | awk '{print $1}')"
if [[ "$FINAL_SHA" != "$HELPER_SHA256" ]]; then
  echo "error: final helper digest changed after move" >&2
  exit 1
fi

if [[ "$RUN_PREFLIGHT" -eq 1 ]]; then
  "$HELPER_BIN" --version
  "$HELPER_BIN" --preflight-json
fi

echo "Built and verified helper: $HELPER_BIN (sha256=$HELPER_SHA256, cdhash=$CDHASH, state=$SOURCE_STATE)"
