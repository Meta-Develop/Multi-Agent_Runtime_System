#!/usr/bin/env bash
# Assemble a clean-source generation bundle and canonical UTF-8 release manifest
# for /Library/Application Support/MARS/VM/generations/<manifest-sha256>/.
#
# Enforces Ed25519-authenticated native-builder receipts for host mars, Swift
# helper, and Linux guest image via --builder-trust-roots, verifies checkout
# lockfiles plus Helper.swift/Virtualization.entitlements digests, derives
# toolchain rust_version from the authenticated host receipt, uses descriptor-
# relative openat(O_NOFOLLOW) input reads + streaming copy, publishes the
# generation directory atomically and exclusively (renameatx_np RENAME_EXCL /
# renameat2 RENAME_NOREPLACE), and re-verifies the entire published generation.

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: assemble-darwin-vm-release.sh \
  --arch <aarch64|x86_64> \
  --repo-root <DIR> \
  --builder-trust-roots <JSON> \
  --host-mars <FILE> \
  --host-receipt <SIGNED_JSON> \
  --helper-bin <FILE> \
  --helper-receipt <SIGNED_JSON> \
  --image-dir <DIR> \
  [--image-receipt <SIGNED_JSON>] \
  --out-dir <DIR> \
  [--rust-version <VERSION>] \
  [--installer <FILE> --installer-notarized-stapled]
EOF
  exit 64
}

ARCH=""
REPO_ROOT=""
BUILDER_TRUST_ROOTS=""
HOST_MARS=""
HOST_RECEIPT=""
HELPER_BIN=""
HELPER_RECEIPT=""
IMAGE_DIR=""
IMAGE_RECEIPT=""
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
    --builder-trust-roots)
      BUILDER_TRUST_ROOTS="${2:-}"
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
    --image-receipt)
      IMAGE_RECEIPT="${2:-}"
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

[[ -n "$ARCH" && -n "$REPO_ROOT" && -n "$BUILDER_TRUST_ROOTS" && -n "$HOST_MARS" && -n "$HOST_RECEIPT" && -n "$HELPER_BIN" && -n "$HELPER_RECEIPT" && -n "$IMAGE_DIR" && -n "$OUT_DIR" ]] || usage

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
  "$BUILDER_TRUST_ROOTS" \
  "$HOST_MARS" \
  "$HOST_RECEIPT" \
  "$HELPER_BIN" \
  "$HELPER_RECEIPT" \
  "$IMAGE_DIR" \
  "$IMAGE_RECEIPT" \
  "$OUT_DIR" \
  "$RUST_VERSION" \
  "$INSTALLER" \
  "$INSTALLER_NOTARIZED" <<'PY'
import ctypes
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import sys

MAX_ROOTFS_BYTES = 5 * 1024 * 1024 * 1024
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
IS_POSIX = os.name == "posix"
BUILDER_RECEIPT_DOMAIN = b"mars.darwin-vm.builder-receipt.v1\x00"
ALLOWED_BUILDER_ROLES = {"host_builder", "helper_builder", "guest_image_builder"}

# --- Pure-Python RFC 8032 strict Ed25519 verifier (zero external deps) ---
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _I) % _P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    cur = pt
    while s > 0:
        if s & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        s >>= 1
    return acc


def _point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE = (_BX, _BY, 1, (_BX * _BY) % _P)


def ed25519_verify(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    a_pt = _decode_point(pub_bytes)
    r_pt = _decode_point(sig_bytes[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _L:
        return False
    k_digest = hashlib.sha512(sig_bytes[:32] + pub_bytes + message).digest()
    k = int.from_bytes(k_digest, "little") % _L
    lhs = _scalar_mul(s, _BASE)
    rhs = _point_add(r_pt, _scalar_mul(k, a_pt))
    return _point_equal(lhs, rhs)


# --- End Ed25519 ---

(
    arch,
    repo_root_s,
    trust_roots_s,
    host_mars_s,
    host_receipt_s,
    helper_bin_s,
    helper_receipt_s,
    image_dir_s,
    image_receipt_s,
    out_dir_s,
    cli_rust_version,
    installer_s,
    installer_notarized_s,
) = sys.argv[1:]


def canonical_bytes(obj: object) -> bytes:
    # Raw UTF-8 matching Rust serde_json canonical encoding byte-for-byte.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def require_sha64(value: object, label: str) -> str:
    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise SystemExit(f"error: {label} must be 64 lowercase hex characters")
    return value


def abs_canonical_path(raw: pathlib.Path, label: str) -> pathlib.Path:
    if not raw.is_absolute():
        raw = pathlib.Path.cwd() / raw
    for part in raw.parts[1:]:
        if part in ("", ".", ".."):
            raise SystemExit(f"error: {label} contains non-canonical component '{part}'")
    return raw


def open_protected_dir_chain(
    path: pathlib.Path,
    label: str,
    strict_leaf_mode: bool = False,
    allow_group_writable_checkout: bool = False,
) -> int:
    path = abs_canonical_path(path, label)
    parts = path.parts
    if not IS_POSIX:
        # Windows fallback: check every component via lstat for symlinks/reparse points.
        cursor = pathlib.Path(parts[0])
        for part in parts[1:]:
            cursor = cursor / part
            if not cursor.exists() and not cursor.is_symlink():
                raise SystemExit(f"error: {label} path missing component {cursor}")
            meta = cursor.lstat()
            if stat.S_ISLNK(meta.st_mode) or not stat.S_ISDIR(meta.st_mode):
                raise SystemExit(f"error: {label} component {cursor} is not a real directory")
        return -1

    euid = os.geteuid()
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
                raise SystemExit(f"error: {label} ancestor '{comp}' is not a directory")
            if st.st_uid not in (0, euid):
                raise SystemExit(
                    f"error: {label} component '{comp}' has untrusted owner uid={st.st_uid}"
                )
            writable = (st.st_mode & 0o022) != 0
            world_writable = (st.st_mode & 0o002) != 0
            root_sticky = st.st_uid == 0 and (st.st_mode & 0o1000) != 0
            if allow_group_writable_checkout and not strict_leaf_mode:
                if world_writable and (is_leaf or not root_sticky):
                    raise SystemExit(
                        f"error: {label} component '{comp}' must not be world-writable"
                    )
            else:
                if is_leaf:
                    if writable:
                        raise SystemExit(
                            f"error: {label} ({path}) must not be group/world-writable"
                        )
                elif writable and not root_sticky:
                    raise SystemExit(
                        f"error: {label} ancestor '{comp}' is group/world-writable without root-owned sticky bit"
                    )
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def open_regular_nofollow(
    path: pathlib.Path,
    label: str,
    require_exec: bool = False,
    strict_mode: bool = False,
    allow_group_writable_checkout: bool = False,
) -> tuple[int, os.stat_result]:
    path = abs_canonical_path(path, label)
    if IS_POSIX:
        parent_fd = open_protected_dir_chain(
            path.parent,
            f"{label} parent",
            strict_leaf_mode=strict_mode,
            allow_group_writable_checkout=allow_group_writable_checkout,
        )
        try:
            fd = os.open(
                path.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                dir_fd=parent_fd,
            )
        finally:
            os.close(parent_fd)
    else:
        open_protected_dir_chain(path.parent, f"{label} parent")
        meta = path.lstat()
        if stat.S_ISLNK(meta.st_mode):
            raise SystemExit(f"error: {label} ({path}) must not be a symlink")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        fd = os.open(str(path), flags)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"error: {label} ({path}) is not a regular file")
        if st.st_size <= 0:
            raise SystemExit(f"error: {label} ({path}) must be non-empty")
        if IS_POSIX:
            euid = os.geteuid()
            if st.st_uid not in (0, euid):
                raise SystemExit(f"error: {label} ({path}) has untrusted owner uid={st.st_uid}")
            if st.st_nlink != 1:
                raise SystemExit(f"error: {label} ({path}) must have a single hard link")
            if strict_mode:
                if (st.st_mode & 0o022) != 0:
                    raise SystemExit(
                        f"error: {label} ({path}) must not be group/world-writable"
                    )
            elif (st.st_mode & 0o002) != 0:
                raise SystemExit(f"error: {label} ({path}) must not be world-writable")
            if require_exec and (st.st_mode & 0o111) == 0:
                raise SystemExit(f"error: {label} ({path}) is not executable")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def read_regular_bytes(
    path: pathlib.Path,
    label: str,
    max_bytes: int = 4 * 1024 * 1024,
    strict_mode: bool = False,
    allow_group_writable_checkout: bool = False,
) -> tuple[bytes, str, int]:
    fd, st = open_regular_nofollow(
        path,
        label,
        strict_mode=strict_mode,
        allow_group_writable_checkout=allow_group_writable_checkout,
    )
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


def copy_and_hash_from_fd(
    src_path: pathlib.Path,
    dst_dir_fd: int,
    dst_rel_parts: tuple[str, ...],
    dst_full_path: pathlib.Path,
    mode: int,
    label: str,
    require_exec: bool = False,
) -> tuple[str, int]:
    src_fd, src_st = open_regular_nofollow(src_path, label, require_exec=require_exec)
    try:
        if IS_POSIX:
            cur_fd = dst_dir_fd
            opened_fds: list[int] = []
            try:
                for sub in dst_rel_parts[:-1]:
                    nfd = os.open(sub, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
                    opened_fds.append(nfd)
                    cur_fd = nfd
                dst_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                dst_fd = os.open(dst_rel_parts[-1], dst_flags, mode, dir_fd=cur_fd)
            finally:
                for ofd in opened_fds:
                    os.close(ofd)
        else:
            dst_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            dst_fd = os.open(str(dst_full_path), dst_flags, mode)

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
            if IS_POSIX:
                os.fchmod(dst_fd, mode)
            os.fsync(dst_fd)
        finally:
            os.close(dst_fd)

        if copied != src_st.st_size:
            raise SystemExit(f"error: {label} changed size during copy ({copied} != {src_st.st_size})")
        return h.hexdigest(), copied
    finally:
        os.close(src_fd)


def verify_file_under_gen(
    gen_dir_fd: int,
    gen_dir_path: pathlib.Path,
    rel_parts: tuple[str, ...],
    expected_sha: str,
    expected_size: int,
    label: str,
) -> None:
    if IS_POSIX:
        cur_fd = gen_dir_fd
        opened_fds: list[int] = []
        try:
            for sub in rel_parts[:-1]:
                nfd = os.open(sub, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
                opened_fds.append(nfd)
                cur_fd = nfd
            fd = os.open(rel_parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
        finally:
            for ofd in opened_fds:
                os.close(ofd)
    else:
        target = gen_dir_path.joinpath(*rel_parts)
        fd, _ = open_regular_nofollow(target, f"published {label}")

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"error: published {label} is not a regular file")
        if IS_POSIX and st.st_nlink != 1:
            raise SystemExit(f"error: published {label} must have a single hard link")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
        if total != expected_size or h.hexdigest() != expected_sha:
            raise SystemExit(f"error: published {label} post-publish digest/size verification failed")
    finally:
        os.close(fd)


def exclusive_rename_dir(parent_fd: int, src_path: pathlib.Path, dst_path: pathlib.Path) -> None:
    if not IS_POSIX:
        os.rename(src_path, dst_path)
        return
    if sys.platform == "darwin":
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        fn = libc.renameatx_np
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        rc = fn(parent_fd, os.fsencode(src_path.name), parent_fd, os.fsencode(dst_path.name), 0x00000004)
        if rc != 0:
            err = ctypes.get_errno()
            raise SystemExit(
                f"error: refusing to overwrite or replace existing generation {dst_path} (renameatx_np errno={err})"
            )
        return
    if sys.platform.startswith("linux"):
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        rc = fn(parent_fd, os.fsencode(src_path.name), parent_fd, os.fsencode(dst_path.name), 1)
        if rc != 0:
            err = ctypes.get_errno()
            raise SystemExit(
                f"error: refusing to overwrite or replace existing generation {dst_path} (renameat2 errno={err})"
            )
        return
    raise SystemExit(f"error: exclusive atomic directory rename unsupported on platform '{sys.platform}'")


def load_builder_trust_roots(path: pathlib.Path) -> dict[str, tuple[str, bytes]]:
    raw, _, _ = read_regular_bytes(path, "builder_trust_roots", strict_mode=True)
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        raise SystemExit("error: builder trust roots must have schema_version=1")
    keys_list = doc.get("keys")
    if not isinstance(keys_list, list) or not keys_list:
        raise SystemExit("error: builder trust roots keys list must be non-empty")
    by_id: dict[str, tuple[str, bytes]] = {}
    seen_pub: set[bytes] = set()
    for entry in keys_list:
        if not isinstance(entry, dict):
            raise SystemExit("error: builder trust root entry must be an object")
        key_id = entry.get("key_id")
        role = entry.get("role")
        pub_hex = require_sha64(entry.get("public_key_hex"), "builder_trust_root.public_key_hex")
        if not isinstance(key_id, str) or not key_id.strip():
            raise SystemExit("error: builder trust root key_id must be non-empty")
        if role not in ALLOWED_BUILDER_ROLES:
            raise SystemExit(f"error: unsupported builder trust root role '{role}'")
        if key_id in by_id:
            raise SystemExit(f"error: duplicate builder trust root key_id '{key_id}'")
        pub_bytes = bytes.fromhex(pub_hex)
        if pub_bytes in seen_pub:
            raise SystemExit("error: duplicate Ed25519 public key material across builder trust roots")
        seen_pub.add(pub_bytes)
        by_id[key_id] = (role, pub_bytes)
    return by_id


def verify_signed_builder_receipt(
    path: pathlib.Path,
    expected_role: str,
    trust_roots: dict[str, tuple[str, bytes]],
    label: str,
) -> tuple[dict, str]:
    raw, envelope_sha, _ = read_regular_bytes(path, label, strict_mode=True)
    envelope = json.loads(raw.decode("utf-8"))
    if not isinstance(envelope, dict) or "receipt" not in envelope or "signature" not in envelope:
        raise SystemExit(
            f"error: {label} must be a signed builder receipt envelope with 'receipt' and 'signature'"
        )
    receipt = envelope["receipt"]
    sig = envelope["signature"]
    if not isinstance(receipt, dict) or not isinstance(sig, dict):
        raise SystemExit(f"error: {label} envelope contains invalid receipt or signature structure")
    if sig.get("algorithm") != "ed25519":
        raise SystemExit(f"error: {label} signature algorithm must be 'ed25519'")
    key_id = sig.get("key_id")
    sig_hex = sig.get("signature_hex")
    if not isinstance(key_id, str) or key_id not in trust_roots:
        raise SystemExit(f"error: {label} signed by unknown key_id '{key_id}'")
    key_role, pub_bytes = trust_roots[key_id]
    if key_role != expected_role:
        raise SystemExit(
            f"error: {label} key '{key_id}' has role '{key_role}', expected '{expected_role}'"
        )
    if not isinstance(sig_hex, str) or not HEX128_RE.fullmatch(sig_hex):
        raise SystemExit(f"error: {label} signature_hex must be 128 lowercase hex characters")
    if receipt.get("builder_role") != expected_role:
        raise SystemExit(
            f"error: {label} receipt builder_role '{receipt.get('builder_role')}' != '{expected_role}'"
        )
    payload = BUILDER_RECEIPT_DOMAIN + canonical_bytes(receipt)
    if not ed25519_verify(pub_bytes, payload, bytes.fromhex(sig_hex)):
        raise SystemExit(f"error: {label} Ed25519 signature verification failed")
    return receipt, envelope_sha


# 0. Load builder trust roots and verify repo/checkout provenance.
trust_roots = load_builder_trust_roots(pathlib.Path(trust_roots_s))
repo_root = abs_canonical_path(pathlib.Path(repo_root_s), "repo_root")
repo_fd = open_protected_dir_chain(repo_root, "repo_root", allow_group_writable_checkout=True)
if IS_POSIX and repo_fd >= 0:
    os.close(repo_fd)

out_dir = abs_canonical_path(pathlib.Path(out_dir_s), "out_dir")
if out_dir.exists() or out_dir.is_symlink():
    out_fd_chk = open_protected_dir_chain(out_dir, "out_dir", strict_leaf_mode=True)
    if IS_POSIX and out_fd_chk >= 0:
        os.close(out_fd_chk)
else:
    parent_fd_chk = open_protected_dir_chain(out_dir.parent, "out_dir parent", strict_leaf_mode=True)
    try:
        if IS_POSIX:
            os.mkdir(out_dir.name, 0o755, dir_fd=parent_fd_chk)
        else:
            out_dir.mkdir(parents=False, exist_ok=False)
    finally:
        if IS_POSIX and parent_fd_chk >= 0:
            os.close(parent_fd_chk)

generations_root = out_dir / "generations"
if not generations_root.exists() and not generations_root.is_symlink():
    out_fd_mk = open_protected_dir_chain(out_dir, "out_dir", strict_leaf_mode=True)
    try:
        if IS_POSIX:
            os.mkdir("generations", 0o755, dir_fd=out_fd_mk)
        else:
            generations_root.mkdir(parents=False, exist_ok=False)
    finally:
        if IS_POSIX and out_fd_mk >= 0:
            os.close(out_fd_mk)

generations_fd = open_protected_dir_chain(generations_root, "generations_root", strict_leaf_mode=True)
stage_dir: pathlib.Path | None = None
try:
    # 1. Verify clean Git source revision and ACTUAL checkout hashes.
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

    cargo_toml_bytes, _, _ = read_regular_bytes(
        repo_root / "Cargo.toml", "Cargo.toml", allow_group_writable_checkout=True
    )
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_toml_bytes.decode("utf-8"))
    if not m:
        raise SystemExit("error: unable to read package version from Cargo.toml")
    package_version = m.group(1)

    _, flake_lock_sha, _ = read_regular_bytes(
        repo_root / "flake.lock", "flake.lock", allow_group_writable_checkout=True
    )
    _, cargo_lock_sha, _ = read_regular_bytes(
        repo_root / "Cargo.lock",
        "Cargo.lock",
        max_bytes=16 * 1024 * 1024,
        allow_group_writable_checkout=True,
    )
    _, actual_helper_src_sha, _ = read_regular_bytes(
        repo_root / "packaging/darwin-vm/Helper.swift",
        "Helper.swift",
        allow_group_writable_checkout=True,
    )
    _, actual_entitlements_sha, _ = read_regular_bytes(
        repo_root / "packaging/darwin-vm/Virtualization.entitlements",
        "Virtualization.entitlements",
        allow_group_writable_checkout=True,
    )

    # 2. Cryptographically verify ALL THREE signed builder receipts BEFORE staging.
    host_receipt, _ = verify_signed_builder_receipt(
        pathlib.Path(host_receipt_s), "host_builder", trust_roots, "host_receipt"
    )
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
    rust_version = host_receipt.get("rust_version")
    if not isinstance(rust_version, str) or not rust_version.strip():
        raise SystemExit("error: host receipt missing authenticated rust_version")
    if cli_rust_version and cli_rust_version != rust_version:
        raise SystemExit(
            f"error: --rust-version '{cli_rust_version}' does not match authenticated host receipt '{rust_version}'"
        )
    require_sha64(host_receipt.get("source_manifest_sha256"), "host_receipt.source_manifest_sha256")

    helper_receipt, _ = verify_signed_builder_receipt(
        pathlib.Path(helper_receipt_s), "helper_builder", trust_roots, "helper_receipt"
    )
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
    if helper_source_sha != actual_helper_src_sha:
        raise SystemExit("error: helper receipt source_sha256 does not match checkout Helper.swift")
    if helper_entitlements_sha != actual_entitlements_sha:
        raise SystemExit("error: helper receipt entitlements_sha256 does not match checkout Virtualization.entitlements")

    expected_kernel = "Image" if arch == "aarch64" else "vmlinuz"
    expected_nix_system = f"{arch}-linux"
    image_dir = abs_canonical_path(pathlib.Path(image_dir_s), "image_dir")
    img_fd_chk = open_protected_dir_chain(image_dir, "image_dir")
    if IS_POSIX and img_fd_chk >= 0:
        os.close(img_fd_chk)
    img_receipt_path = (
        pathlib.Path(image_receipt_s)
        if image_receipt_s
        else (image_dir / "image-receipt.signed.json")
    )
    image_receipt, image_receipt_sha = verify_signed_builder_receipt(
        img_receipt_path, "guest_image_builder", trust_roots, "image_receipt"
    )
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

    # 3. Create private 0700 staging directory under generations_fd and copy artifacts.
    stage_name = f".stage-{secrets.token_hex(8)}"
    stage_dir = generations_root / stage_name
    if IS_POSIX:
        os.mkdir(stage_name, 0o700, dir_fd=generations_fd)
        stage_fd = os.open(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=generations_fd)
    else:
        stage_dir.mkdir(parents=False, exist_ok=False)
        stage_fd = -1

    try:
        for sub in ("bin", "libexec", "guest"):
            if IS_POSIX:
                os.mkdir(sub, 0o755, dir_fd=stage_fd)
            else:
                (stage_dir / sub).mkdir()

        host_sha, host_size = copy_and_hash_from_fd(
            pathlib.Path(host_mars_s),
            stage_fd,
            ("bin", "mars"),
            stage_dir / "bin/mars",
            0o755,
            "host_mars",
            require_exec=True,
        )
        if host_receipt.get("sha256") != host_sha or host_receipt.get("size_bytes") != host_size:
            raise SystemExit("error: host mars bytes do not match host-build-receipt.json")

        helper_sha, helper_size = copy_and_hash_from_fd(
            pathlib.Path(helper_bin_s),
            stage_fd,
            ("libexec", "mars-darwin-vm"),
            stage_dir / "libexec/mars-darwin-vm",
            0o755,
            "helper_bin",
            require_exec=True,
        )
        if helper_receipt.get("sha256") != helper_sha or helper_receipt.get("size_bytes") != helper_size:
            raise SystemExit("error: helper binary bytes do not match helper-build-receipt.json")

        kernel_sha, kernel_size = copy_and_hash_from_fd(
            image_dir / "guest" / expected_kernel,
            stage_fd,
            ("guest", expected_kernel),
            stage_dir / f"guest/{expected_kernel}",
            0o644,
            "guest kernel",
        )
        initrd_sha, initrd_size = copy_and_hash_from_fd(
            image_dir / "guest/initrd.img",
            stage_fd,
            ("guest", "initrd.img"),
            stage_dir / "guest/initrd.img",
            0o644,
            "guest initrd",
        )
        rootfs_sha, rootfs_size = copy_and_hash_from_fd(
            image_dir / "guest/rootfs.ext4",
            stage_fd,
            ("guest", "rootfs.ext4"),
            stage_dir / "guest/rootfs.ext4",
            0o644,
            "guest rootfs",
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
        for fw_key in ("firewall_source_sha256", "firewall_policy_sha256"):
            fw_val = image_receipt.get(fw_key)
            if fw_val is not None:
                if not isinstance(fw_val, str) or len(fw_val) != 64 or any(c not in "0123456789abcdef" for c in fw_val):
                    raise SystemExit(f"error: image_receipt.{fw_key} must be 64 lowercase hex chars")
                manifest["guest_image"][fw_key] = fw_val
        if manifest["toolchain"]["nix_version"] is None:
            del manifest["toolchain"]["nix_version"]

        if installer_s:
            inst_path = pathlib.Path(installer_s)
            inst_sha, inst_size = hash_regular_nofollow(
                inst_path, "installer", max_bytes=2 * 1024 * 1024 * 1024
            )
            manifest["installer"] = {
                "filename": inst_path.name,
                "sha256": inst_sha,
                "size_bytes": inst_size,
                "notarized": installer_notarized_s == "1",
                "stapled": installer_notarized_s == "1",
            }

        manifest_bytes = canonical_bytes(manifest)
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        manifest_payload = manifest_bytes + b"\n"
        manifest_payload_sha = hashlib.sha256(manifest_payload).hexdigest()
        digest_payload = f"{manifest_sha256}\n".encode("utf-8")
        digest_payload_sha = hashlib.sha256(digest_payload).hexdigest()

        for fname, payload in (
            ("darwin-vm-manifest.unsigned.json", manifest_payload),
            ("manifest.sha256", digest_payload),
        ):
            if IS_POSIX:
                ffd = os.open(fname, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=stage_fd)
            else:
                ffd = os.open(str(stage_dir / fname), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(ffd, view)
                    view = view[written:]
                if IS_POSIX:
                    os.fchmod(ffd, 0o644)
                os.fsync(ffd)
            finally:
                os.close(ffd)

        if IS_POSIX:
            for sub in ("bin", "libexec", "guest"):
                sfd = os.open(sub, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=stage_fd)
                try:
                    os.fsync(sfd)
                finally:
                    os.close(sfd)
            os.fchmod(stage_fd, 0o755)
            os.fsync(stage_fd)
    finally:
        if IS_POSIX and stage_fd >= 0:
            os.close(stage_fd)

    # 4. Exclusive atomic publish (refuses even an existing empty directory on Unix).
    gen_dir = generations_root / manifest_sha256
    exclusive_rename_dir(generations_fd, stage_dir, gen_dir)
    if IS_POSIX:
        os.fsync(generations_fd)
    stage_dir = None

    # 5. Re-open published generation descriptor and verify every published file.
    if IS_POSIX:
        pub_fd = os.open(
            manifest_sha256,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=generations_fd,
        )
    else:
        pub_fd = -1
    try:
        for rel_parts, exp_sha, exp_sz, lbl in (
            (("bin", "mars"), host_sha, host_size, "host_mars"),
            (("libexec", "mars-darwin-vm"), helper_sha, helper_size, "helper_bin"),
            (("guest", expected_kernel), kernel_sha, kernel_size, "guest kernel"),
            (("guest", "initrd.img"), initrd_sha, initrd_size, "guest initrd"),
            (("guest", "rootfs.ext4"), rootfs_sha, rootfs_size, "guest rootfs"),
            (("darwin-vm-manifest.unsigned.json",), manifest_payload_sha, len(manifest_payload), "manifest"),
            (("manifest.sha256",), digest_payload_sha, len(digest_payload), "manifest.sha256"),
        ):
            verify_file_under_gen(pub_fd, gen_dir, rel_parts, exp_sha, exp_sz, lbl)
    finally:
        if IS_POSIX and pub_fd >= 0:
            os.close(pub_fd)

    print(f"Assembled clean generation: {gen_dir}")
    print(f"manifest_sha256={manifest_sha256}")
finally:
    if IS_POSIX and generations_fd >= 0:
        os.close(generations_fd)
    if stage_dir is not None and stage_dir.exists():
        shutil.rmtree(stage_dir, ignore_errors=True)
PY
