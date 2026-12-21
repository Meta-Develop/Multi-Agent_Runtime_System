#!/usr/bin/env bash
# Offline Ed25519 release-manifest signer and atomic current-generation selector
# publisher for /Library/Application Support/MARS/VM/ (Slice 5-VM Phase 5v-b).
#
# Uses pure Python 3 stdlib RFC 8032 Ed25519 with exact Rust domain separation:
#   domain = b"mars.darwin_vm.release_manifest.v1\x00"
#   message = domain || len_u64_be(canonical_manifest) || canonical_manifest
#
# Security properties:
# - Private signing seeds are read ONLY from a strict 0400/0600 regular non-symlink
#   file via --signing-key-file (never argv or environment variables).
# - Every install-root, generation, and artifact read/write traverses protected
#   directory descriptors with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC on POSIX.
# - Verifies canonical manifest SHA-256 and EVERY referenced generation artifact's
#   exact size and SHA-256 before signing or updating current-generation.
# - Publishes darwin-vm-manifest.json and current-generation via private temp
#   files + fsync + atomic directory-fd rename + fsync(dir).

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: sign-darwin-vm-manifest.sh \
  --install-root <DIR> \
  --generation <64_HEX_MANIFEST_SHA256> \
  --key-id <KEY_ID> \
  --signing-key-file <SEED_FILE> \
  [--publish-current-generation] \
  [--emit-trust-root <OUT_JSON>] \
  [--require-root-owned] \
  [--allow-replace]
EOF
  exit 64
}

INSTALL_ROOT=""
GENERATION=""
KEY_ID=""
SIGNING_KEY_FILE=""
PUBLISH_SELECTOR=0
EMIT_TRUST_ROOT=""
REQUIRE_ROOT_OWNED=0
ALLOW_REPLACE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-root)
      INSTALL_ROOT="${2:-}"
      shift 2
      ;;
    --generation)
      GENERATION="${2:-}"
      shift 2
      ;;
    --key-id)
      KEY_ID="${2:-}"
      shift 2
      ;;
    --signing-key-file)
      SIGNING_KEY_FILE="${2:-}"
      shift 2
      ;;
    --publish-current-generation)
      PUBLISH_SELECTOR=1
      shift
      ;;
    --emit-trust-root)
      EMIT_TRUST_ROOT="${2:-}"
      shift 2
      ;;
    --require-root-owned)
      REQUIRE_ROOT_OWNED=1
      shift
      ;;
    --allow-replace)
      ALLOW_REPLACE=1
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage
      ;;
  esac
done

[[ -n "$INSTALL_ROOT" && -n "$GENERATION" && -n "$KEY_ID" && -n "$SIGNING_KEY_FILE" ]] || usage

PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" - \
  "$INSTALL_ROOT" \
  "$GENERATION" \
  "$KEY_ID" \
  "$SIGNING_KEY_FILE" \
  "$PUBLISH_SELECTOR" \
  "$EMIT_TRUST_ROOT" \
  "$REQUIRE_ROOT_OWNED" \
  "$ALLOW_REPLACE" <<'PY'
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import sys

IS_POSIX = os.name == "posix"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_ROOTFS_BYTES = 5 * 1024 * 1024 * 1024
DOMAIN_RELEASE_MANIFEST_V1 = b"mars.darwin_vm.release_manifest.v1\x00"

# --- Pure-Python RFC 8032 Ed25519 sign + verify (zero external deps) ---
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


def _encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    z_inv = pow(z, _P - 2, _P)
    ax = (x * z_inv) % _P
    ay = (y * z_inv) % _P
    enc = bytearray(ay.to_bytes(32, "little"))
    if ax & 1:
        enc[31] |= 0x80
    return bytes(enc)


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


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise SystemExit("error: Ed25519 signing seed must be exactly 32 bytes")
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    return _encode_point(_scalar_mul(a, _BASE))


def ed25519_sign(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    if len(seed) != 32:
        raise SystemExit("error: Ed25519 signing seed must be exactly 32 bytes")
    h = bytearray(hashlib.sha512(seed).digest())
    prefix = bytes(h[32:])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    pub = _encode_point(_scalar_mul(a, _BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _encode_point(_scalar_mul(r, _BASE))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return pub, r_enc + s.to_bytes(32, "little")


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


def canonical_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def domain_separated_message(domain: bytes, payload: bytes) -> bytes:
    return domain + len(payload).to_bytes(8, "big") + payload


def abs_canonical_path(raw: pathlib.Path, label: str) -> pathlib.Path:
    if not raw.is_absolute():
        raw = pathlib.Path.cwd() / raw
    for part in raw.parts[1:]:
        if part in ("", ".", ".."):
            raise SystemExit(f"error: {label} contains non-canonical component '{part}'")
    return raw


def is_trusted_uid(uid: int, require_root_owned: bool) -> bool:
    if require_root_owned:
        return uid == 0
    return uid in (0, os.geteuid())


def open_protected_dir_chain(
    path: pathlib.Path,
    label: str,
    require_root_owned: bool,
) -> int:
    path = abs_canonical_path(path, label)
    parts = path.parts
    if not IS_POSIX:
        raise SystemExit("error: sign-darwin-vm-manifest.sh requires a POSIX platform")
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
            if not is_trusted_uid(st.st_uid, require_root_owned):
                raise SystemExit(
                    f"error: {label} component '{comp}' has untrusted owner uid={st.st_uid}"
                )
            writable = (st.st_mode & 0o022) != 0
            root_sticky = st.st_uid == 0 and (st.st_mode & 0o1000) != 0
            if is_leaf:
                if writable:
                    raise SystemExit(
                        f"error: {label} ({path}) must not be group/world-writable"
                    )
            elif writable and not root_sticky:
                raise SystemExit(
                    f"error: {label} ancestor '{comp}' is group/world-writable without root sticky bit"
                )
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def open_subdir_nofollow(
    parent_fd: int, name: str, label: str, require_root_owned: bool
) -> int:
    if not name or "/" in name or name in (".", ".."):
        raise SystemExit(f"error: {label} has invalid directory component '{name}'")
    fd = os.open(
        name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SystemExit(f"error: {label} is not a directory")
        if not is_trusted_uid(st.st_uid, require_root_owned):
            raise SystemExit(f"error: {label} has untrusted owner uid={st.st_uid}")
        if (st.st_mode & 0o022) != 0:
            raise SystemExit(f"error: {label} must not be group/world-writable")
        return fd
    except Exception:
        os.close(fd)
        raise


def read_regular_under_dir(
    dir_fd: int,
    rel_parts: tuple[str, ...],
    label: str,
    max_bytes: int,
    require_root_owned: bool,
    strict_private_mode: bool = False,
) -> bytes:
    cur_fd = dir_fd
    opened_fds: list[int] = []
    try:
        for comp in rel_parts[:-1]:
            sub_fd = open_subdir_nofollow(cur_fd, comp, f"{label}/{comp}", require_root_owned)
            opened_fds.append(sub_fd)
            cur_fd = sub_fd
        leaf = rel_parts[-1]
        if not leaf or "/" in leaf or leaf in (".", ".."):
            raise SystemExit(f"error: {label} has invalid filename '{leaf}'")
        ffd = os.open(
            leaf,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=cur_fd,
        )
        try:
            st = os.fstat(ffd)
            if not stat.S_ISREG(st.st_mode):
                raise SystemExit(f"error: {label} is not a regular file")
            if st.st_nlink != 1:
                raise SystemExit(f"error: {label} must have a single hard link")
            if not is_trusted_uid(st.st_uid, require_root_owned):
                raise SystemExit(f"error: {label} has untrusted owner uid={st.st_uid}")
            if strict_private_mode:
                if (st.st_mode & 0o077) != 0:
                    raise SystemExit(
                        f"error: {label} must be owner-only (0400/0600); observed mode {oct(stat.S_IMODE(st.st_mode))}"
                    )
            elif (st.st_mode & 0o022) != 0:
                raise SystemExit(f"error: {label} must not be group/world-writable")
            if st.st_size <= 0 or st.st_size > max_bytes:
                raise SystemExit(
                    f"error: {label} size {st.st_size} outside valid range (1..={max_bytes})"
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(ffd, 65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise SystemExit(f"error: {label} exceeded max size {max_bytes}")
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(ffd)
    finally:
        for fd in reversed(opened_fds):
            os.close(fd)


def verify_artifact_under_gen(
    gen_fd: int,
    relative_path: str,
    expected_sha256: str,
    expected_size: int,
    label: str,
    require_root_owned: bool,
    max_bytes: int | None = None,
) -> None:
    if not isinstance(relative_path, str) or not relative_path or relative_path.startswith("/"):
        raise SystemExit(f"error: {label} has invalid relative_path '{relative_path}'")
    parts = tuple(relative_path.split("/"))
    if any(p in ("", ".", "..") for p in parts):
        raise SystemExit(f"error: {label} relative_path contains traversal: '{relative_path}'")
    if not isinstance(expected_sha256, str) or not HEX64_RE.fullmatch(expected_sha256):
        raise SystemExit(f"error: {label} expected sha256 is invalid")
    if not isinstance(expected_size, int) or expected_size <= 0:
        raise SystemExit(f"error: {label} expected size must be positive")
    if max_bytes is not None and expected_size >= max_bytes:
        raise SystemExit(f"error: {label} expected size {expected_size} >= {max_bytes}")

    cur_fd = gen_fd
    opened: list[int] = []
    try:
        for comp in parts[:-1]:
            sub_fd = open_subdir_nofollow(cur_fd, comp, f"{label}/{comp}", require_root_owned)
            opened.append(sub_fd)
            cur_fd = sub_fd
        ffd = os.open(
            parts[-1],
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=cur_fd,
        )
        try:
            st = os.fstat(ffd)
            if not stat.S_ISREG(st.st_mode):
                raise SystemExit(f"error: {label} ({relative_path}) is not a regular file")
            if st.st_nlink != 1:
                raise SystemExit(f"error: {label} ({relative_path}) must have a single hard link")
            if not is_trusted_uid(st.st_uid, require_root_owned):
                raise SystemExit(
                    f"error: {label} ({relative_path}) has untrusted owner uid={st.st_uid}"
                )
            if (st.st_mode & 0o022) != 0:
                raise SystemExit(
                    f"error: {label} ({relative_path}) must not be group/world-writable"
                )
            if st.st_size != expected_size:
                raise SystemExit(
                    f"error: {label} ({relative_path}) size mismatch ({st.st_size} != {expected_size})"
                )
            h = hashlib.sha256()
            seen = 0
            while True:
                chunk = os.read(ffd, 1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                seen += len(chunk)
            if seen != expected_size or h.hexdigest() != expected_sha256:
                raise SystemExit(
                    f"error: {label} ({relative_path}) SHA-256 mismatch against manifest"
                )
        finally:
            os.close(ffd)
    finally:
        for fd in reversed(opened):
            os.close(fd)


def atomic_write_under_dir(
    dir_fd: int,
    target_name: str,
    payload: bytes,
    mode: int,
    allow_replace: bool,
) -> None:
    if not allow_replace:
        try:
            os.lstat(target_name, dir_fd=dir_fd)
            raise SystemExit(
                f"error: {target_name} already exists (pass --allow-replace to replace)"
            )
        except FileNotFoundError:
            pass
    tmp_name = f".{target_name}.tmp-{secrets.token_hex(8)}"
    tfd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=dir_fd,
    )
    try:
        try:
            view = memoryview(payload)
            while view:
                written = os.write(tfd, view)
                view = view[written:]
            os.fchmod(tfd, mode)
            os.fsync(tfd)
        finally:
            os.close(tfd)
        os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def load_signing_seed(key_path: pathlib.Path) -> bytes:
    key_path = abs_canonical_path(key_path, "signing_key_file")
    parent_fd = open_protected_dir_chain(key_path.parent, "signing_key_file parent", False)
    try:
        raw = read_regular_under_dir(
            parent_fd,
            (key_path.name,),
            "signing_key_file",
            max_bytes=256,
            require_root_owned=False,
            strict_private_mode=True,
        )
    finally:
        os.close(parent_fd)
    if len(raw) == 32:
        return raw
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise SystemExit(
            f"error: signing_key_file must be 32 raw bytes or 64 hex characters: {exc}"
        )
    if len(text) != 64 or not re.fullmatch(r"[0-9a-fA-F]{64}", text):
        raise SystemExit("error: signing_key_file must be 32 raw bytes or 64 hex characters")
    return bytes.fromhex(text)


(
    install_root_s,
    generation,
    key_id,
    signing_key_file_s,
    publish_selector_s,
    emit_trust_root_s,
    require_root_owned_s,
    allow_replace_s,
) = sys.argv[1:]

if not HEX64_RE.fullmatch(generation):
    raise SystemExit("error: --generation must be 64 lowercase hex characters")
if not key_id.strip() or any(ch.isspace() or ord(ch) < 32 for ch in key_id):
    raise SystemExit("error: --key-id must be a non-empty token without whitespace or control chars")

publish_selector = publish_selector_s == "1"
require_root_owned = require_root_owned_s == "1"
allow_replace = allow_replace_s == "1"

seed = load_signing_seed(pathlib.Path(signing_key_file_s))

install_root = abs_canonical_path(pathlib.Path(install_root_s), "install_root")
install_root_fd = open_protected_dir_chain(install_root, "install_root", require_root_owned)
try:
    generations_fd = open_subdir_nofollow(
        install_root_fd, "generations", "generations", require_root_owned
    )
    try:
        gen_fd = open_subdir_nofollow(
            generations_fd, generation, f"generations/{generation}", require_root_owned
        )
        try:
            unsigned_bytes = read_regular_under_dir(
                gen_fd,
                ("darwin-vm-manifest.unsigned.json",),
                "darwin-vm-manifest.unsigned.json",
                MAX_MANIFEST_BYTES,
                require_root_owned,
            )
            digest_bytes = read_regular_under_dir(
                gen_fd,
                ("manifest.sha256",),
                "manifest.sha256",
                256,
                require_root_owned,
            )
            recorded_sha = digest_bytes.decode("utf-8").strip()
            if recorded_sha != generation:
                raise SystemExit(
                    f"error: manifest.sha256 ({recorded_sha}) does not match --generation ({generation})"
                )

            manifest = json.loads(unsigned_bytes.decode("utf-8"))
            if not isinstance(manifest, dict):
                raise SystemExit("error: unsigned manifest must be a JSON object")
            if manifest.get("schema_version") != 1:
                raise SystemExit(
                    f"error: unsupported manifest schema_version {manifest.get('schema_version')}"
                )
            if manifest.get("source_state") != "clean":
                raise SystemExit(
                    f"error: refusing to sign non-clean manifest (source_state={manifest.get('source_state')!r})"
                )

            canonical_manifest = canonical_bytes(manifest)
            computed_sha = hashlib.sha256(canonical_manifest).hexdigest()
            if computed_sha != generation:
                raise SystemExit(
                    f"error: canonical manifest SHA-256 ({computed_sha}) does not match --generation ({generation})"
                )

            # Verify every artifact referenced by the manifest before signing.
            host_mars = manifest["host_mars"]
            verify_artifact_under_gen(
                gen_fd,
                host_mars["relative_path"],
                host_mars["sha256"],
                host_mars["size_bytes"],
                "host_mars",
                require_root_owned,
            )
            helper = manifest["helper"]
            verify_artifact_under_gen(
                gen_fd,
                helper["relative_path"],
                helper["sha256"],
                helper["size_bytes"],
                "helper",
                require_root_owned,
            )
            guest_image = manifest["guest_image"]
            verify_artifact_under_gen(
                gen_fd,
                guest_image["kernel"]["relative_path"],
                guest_image["kernel"]["sha256"],
                guest_image["kernel"]["size_bytes"],
                "guest_image.kernel",
                require_root_owned,
            )
            verify_artifact_under_gen(
                gen_fd,
                guest_image["initrd"]["relative_path"],
                guest_image["initrd"]["sha256"],
                guest_image["initrd"]["size_bytes"],
                "guest_image.initrd",
                require_root_owned,
            )
            rootfs = guest_image["rootfs"]
            if rootfs.get("read_only") is not True:
                raise SystemExit("error: guest_image.rootfs.read_only must be true")
            verify_artifact_under_gen(
                gen_fd,
                rootfs["relative_path"],
                rootfs["expanded_sha256"],
                rootfs["expanded_bytes"],
                "guest_image.rootfs",
                require_root_owned,
                max_bytes=MAX_ROOTFS_BYTES,
            )

            message = domain_separated_message(DOMAIN_RELEASE_MANIFEST_V1, canonical_manifest)
            pub_bytes, sig_bytes = ed25519_sign(seed, message)
            if not ed25519_verify(pub_bytes, message, sig_bytes):
                raise SystemExit("error: Ed25519 self-verification failed")

            signed_envelope = {
                "manifest": manifest,
                "signature": {
                    "algorithm": "ed25519",
                    "key_id": key_id,
                    "signature_hex": sig_bytes.hex(),
                },
            }
            signed_payload = canonical_bytes(signed_envelope) + b"\n"
            atomic_write_under_dir(
                gen_fd,
                "darwin-vm-manifest.json",
                signed_payload,
                0o644,
                allow_replace=allow_replace,
            )

            # Re-read and verify written signed manifest directly from gen_fd.
            written_signed = read_regular_under_dir(
                gen_fd,
                ("darwin-vm-manifest.json",),
                "darwin-vm-manifest.json",
                MAX_MANIFEST_BYTES,
                require_root_owned,
            )
            if written_signed != signed_payload:
                raise SystemExit("error: darwin-vm-manifest.json readback mismatch")
        finally:
            os.close(gen_fd)
    finally:
        os.close(generations_fd)

    if publish_selector:
        selector_payload = f"{generation}\n".encode("ascii")
        atomic_write_under_dir(
            install_root_fd,
            "current-generation",
            selector_payload,
            0o644,
            allow_replace=True,
        )
        observed_selector = read_regular_under_dir(
            install_root_fd,
            ("current-generation",),
            "current-generation",
            256,
            require_root_owned,
        )
        if observed_selector != selector_payload:
            raise SystemExit("error: current-generation selector readback mismatch")
finally:
    os.close(install_root_fd)

if emit_trust_root_s:
    trust_path = abs_canonical_path(pathlib.Path(emit_trust_root_s), "emit_trust_root")
    trust_parent_fd = open_protected_dir_chain(trust_path.parent, "emit_trust_root parent", False)
    try:
        trust_doc = {
            "key_id": key_id,
            "purpose": "release_manifest",
            "public_key_hex": pub_bytes.hex(),
        }
        atomic_write_under_dir(
            trust_parent_fd,
            trust_path.name,
            canonical_bytes(trust_doc) + b"\n",
            0o644,
            allow_replace=True,
        )
    finally:
        os.close(trust_parent_fd)

print(f"Signed release manifest: {install_root / 'generations' / generation / 'darwin-vm-manifest.json'}")
print(f"manifest_sha256={generation}")
print(f"public_key_hex={pub_bytes.hex()}")
if publish_selector:
    print(f"Published current-generation -> {generation}")
PY
