#!/usr/bin/env python3
"""OS-portable macOS Lima Linux VM setup for MARS; Python 3.9+, stdlib only.

Plans only inspect explicitly supplied vendor files. Check is read-only. Apply creates or
re-verifies a MARS-owned isolated Lima Ubuntu LTS VM (zero macOS host mounts,
no SSH agent forwarding), installs Linux prerequisites, builds a source-revision-
bound `mars` binary with the committed rust-toolchain.toml channel, and creates
owner-private persistent state and transient runtime roots.
"""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX hosts running offline tests
    fcntl = None


CREATED_BY = 'mars-macos-setup'
DEFAULT_VM_NAME = 'mars-runtime'
LEGACY_VM_NAME = 'mars-linux'
BUNDLE_TRANSFER_TIMEOUT_SECONDS = 300
GUEST_LOCAL_PERSISTENT_FSTYPES = frozenset(('ext4', 'xfs', 'btrfs'))
FORBIDDEN_MACOS_SHARE_PREFIXES = ('/Users', '/mnt/mac', '/Volumes')
TRANSIENT_ROOT_SEGMENTS = frozenset(('run', 'tmp', 'dev', 'proc', 'sys'))
VM_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
HEX40_RE = re.compile(r'[0-9a-f]{40}')
MACHINE_ID_RE = re.compile(r'^[0-9a-f]{32}$')
TOOLCHAIN_CHANNEL_RE = re.compile(r'^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$')
MEMORY_RE = re.compile(r'^[1-9][0-9]*GiB$')
DISK_RE = re.compile(r'^[1-9][0-9]*GiB$')
UNIT_PATTERNS = ('mars-macos-*', 'mars-process-*')
SYSTEMCTL_LIST_FLAGS = ('--all', '--no-legend', '--no-pager', '--plain')
REQUIRED_APT_PACKAGES = (
    'python3',
    'util-linux',
    'git',
    'build-essential',
    'pkg-config',
    'libdbus-1-dev',
    'bubblewrap',
    'ripgrep',
    'curl',
    'jq',
)
REQUIRED_MARS_COMMANDS = ('plan', 'run', 'collect')


class Refusal(ValueError):
    """An unsafe input, ownership mismatch, or unverified prerequisite."""


def require(condition, message):
    if not condition:
        raise Refusal(message)


def clean_text(value, empty=False):
    return (isinstance(value, str) and (empty or bool(value)) and
            len(value) <= 4096 and
            not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value))


def validate_vm_name(value):
    require(clean_text(value) and bool(VM_NAME_RE.fullmatch(value)),
            'An explicit, simple Lima VM name is required')
    return value


def resolve_vm_name(explicit_vm, env=None, home_dir=None, existing_vms=None):
    """Resolve the target Lima VM name with backwards-compatible mars-linux fallback.

    Precedence:
    1. Explicit --vm flag (never falls back).
    2. Explicit non-empty MARS_LIMA_VM environment variable (never falls back).
    3. Default 'mars-runtime', falling back to an existing 'mars-linux' VM when
       'mars-runtime' is absent and 'mars-linux' is present in existing_vms or
       via its host ownership record.
    """
    if explicit_vm is not None:
        return validate_vm_name(explicit_vm)
    source = os.environ if env is None else env
    env_vm = source.get('MARS_LIMA_VM')
    if env_vm is not None and env_vm.strip():
        return validate_vm_name(env_vm)
    if existing_vms is not None or home_dir is not None:
        vms = set(existing_vms or ())
        default_present = DEFAULT_VM_NAME in vms or (
            home_dir is not None and any(
                os.path.lexists(path) for path in (
                    vm_record_path(home_dir, DEFAULT_VM_NAME),
                    vm_creating_path(home_dir, DEFAULT_VM_NAME),
                    vm_active_path(home_dir, DEFAULT_VM_NAME),
                )
            )
        )
        legacy_present = LEGACY_VM_NAME in vms or (
            home_dir is not None and os.path.lexists(vm_record_path(home_dir, LEGACY_VM_NAME))
        )
        if not default_present and legacy_present:
            return LEGACY_VM_NAME
    return DEFAULT_VM_NAME


def is_macos_share_path(path):
    for prefix in FORBIDDEN_MACOS_SHARE_PREFIXES:
        if path == prefix or path.startswith(prefix + '/'):
            return True
    return False


def linux_private_path(value, label, persistent=False):
    require(clean_text(value) and value.startswith('/') and '\\' not in value,
            label + ' must be an absolute Linux path')
    require(not value.startswith('//'), label + ' must not use UNC/double-slash prefixes')
    parts = value.split('/')[1:]
    require(bool(parts) and all(part and part not in ('.', '..') and part == part.strip()
                                for part in parts),
            label + ' has an ambiguous or noncanonical spelling')
    normalized = '/' + '/'.join(parts)
    require(not is_macos_share_path(normalized),
            label + ' must be guest-private, outside macOS host mounts (/Users, /mnt/mac, /Volumes)')
    if persistent:
        require(parts[0] not in TRANSIENT_ROOT_SEGMENTS,
                label + ' requires persistent Linux storage, separate from transient runtime')
    return normalized


def check_separation(left, right, message):
    if left is not None and right is not None:
        left_norm = left.rstrip('/') or '/'
        right_norm = right.rstrip('/') or '/'
        require(not (left_norm == right_norm or
                     left_norm.startswith(right_norm.rstrip('/') + '/') or
                     right_norm.startswith(left_norm.rstrip('/') + '/')), message)


def is_managed_mode(env=None):
    source = os.environ if env is None else env
    return (source.get('MARS_MANAGED_EXECUTION') == '1' or
            source.get('MARS_REQUIRE_ADMISSION_GATE') == '1')


def command(argv, capture=False, timeout=None, input_bytes=None, stdin_file=None):
    """Shell-free host runner with close_fds=True."""
    binary = input_bytes is not None
    options = {
        'close_fds': True,
        'check': False,
        'timeout': timeout,
    }
    if binary:
        options['input'] = input_bytes
    else:
        options['stdin'] = subprocess.DEVNULL if stdin_file is None else stdin_file
        options['text'] = True
        options['encoding'] = 'utf-8'
    if capture:
        options.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return subprocess.run(argv, **options)


def probe_output(run, argv, timeout=20):
    result = run(argv, capture=True, timeout=timeout)
    require(result.returncode == 0, 'Probe failed: ' + json.dumps(argv))
    out = result.stdout
    if isinstance(out, bytes):
        out = out.decode('utf-8', errors='replace')
    require(isinstance(out, str), 'Probe returned no text')
    return out


def lima_shell_prefix(vm, workdir='/'):
    return ['limactl', 'shell', '--workdir', workdir, vm, '--']


def make_scope_unit(role):
    return f'mars-macos-{role}-{os.getpid()}-{secrets.token_hex(4)}.scope'


def vm_record_path(home_dir, vm):
    return os.path.join(home_dir, f'{vm}.vm-record')


def vm_lock_path(home_dir, vm):
    return os.path.join(home_dir, f'.mars-macos-vm-{vm}.lock')


def vm_creating_path(home_dir, vm):
    return os.path.join(home_dir, f'.mars-macos-vm-{vm}.creating')


def vm_active_path(home_dir, vm):
    return os.path.join(home_dir, f'.mars-macos-vm-{vm}.active')


@contextmanager
def acquire_vm_lock(home_dir, vm):
    require(fcntl is not None, 'POSIX fcntl locking is required for VM setup')
    path = vm_lock_path(home_dir, vm)
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Refusal(f'Could not acquire exclusive VM lock for {vm}: another invocation is active') from exc
        yield path
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def write_exclusive_file(path, text, mode=0o600):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise Refusal(f'Refusing to overwrite existing file: {path}') from exc
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(text)


@contextmanager
def provisioning_marker(path, payload, verify_clearance):
    """Release this apply's marker only after verified guest unit clearance."""
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    owned = None
    entered = False
    try:
        owned = os.fstat(fd)
        with os.fdopen(fd, 'w', encoding='utf-8', closefd=False) as stream:
            stream.write(json.dumps(payload, sort_keys=True) + '\n')
        entered = True
        yield
    finally:
        try:
            current = os.lstat(path)
            if owned is not None and (current.st_dev, current.st_ino) == (owned.st_dev, owned.st_ino):
                if entered:
                    try:
                        verify_clearance()
                    except Exception as exc:
                        raise Refusal(f'Provisioning marker retained ({path}): '
                                      f'guest unit clearance was not verified: {exc}') from exc
                # Clearance probes may take time; never remove a replacement.
                current = os.lstat(path)
                if (current.st_dev, current.st_ino) == (owned.st_dev, owned.st_ino):
                    os.unlink(path)
        except FileNotFoundError:
            pass
        finally:
            os.close(fd)


def default_vm_memory_gib(sysconf_fn=None):
    """Derive default VM memory ceiling (25% of host RAM clamped to 8..16 GiB) without subprocesses."""
    lookup = getattr(os, 'sysconf', None) if sysconf_fn is None else sysconf_fn
    if lookup is None:
        return '8GiB'
    try:
        pages = lookup('SC_PHYS_PAGES')
        page_size = lookup('SC_PAGE_SIZE')
    except (OSError, ValueError, TypeError):
        return '8GiB'
    if (not isinstance(pages, int) or not isinstance(page_size, int)
            or pages <= 0 or page_size <= 0):
        return '8GiB'
    total_gib = (pages * page_size) // (1024 ** 3)
    target_gib = max(8, min(16, total_gib // 4))
    return f'{target_gib}GiB'


def generate_lima_yaml(cpus=4, memory='8GiB', disk='40GiB',
                       image_location='template://ubuntu-lts'):
    require(isinstance(cpus, int) and 1 <= cpus <= 64, 'cpus must be between 1 and 64')
    require(clean_text(memory) and bool(MEMORY_RE.fullmatch(memory)),
            'memory must look like 8GiB')
    require(clean_text(disk) and bool(DISK_RE.fullmatch(disk)),
            'disk must look like 40GiB')
    require(clean_text(image_location), 'image_location must be non-empty')
    return (
        f'base:\n'
        f'  - {image_location}\n'
        f'cpus: {cpus}\n'
        f'memory: "{memory}"\n'
        f'disk: "{disk}"\n'
        f'mounts: []\n'
        f'ssh:\n'
        f'  forwardAgent: false\n'
    )


def parse_vm_record(record_path):
    """Read and validate an existing VM ownership record without following symlinks."""
    require(os.path.lexists(record_path), f'VM ownership record missing: {record_path}')
    info = os.lstat(record_path)
    require(stat.S_ISREG(info.st_mode), f'VM ownership record must be a regular non-symlink file: {record_path}')
    with open(record_path, 'r', encoding='utf-8') as stream:
        lines = stream.read().splitlines()
    fields = {}
    for line in lines:
        if '=' in line and not line.startswith('NAME'):
            key, _, val = line.partition('=')
            if key in ('created_by', 'created_at', 'provider', 'name', 'machine_id'):
                require(key not in fields, f'Duplicate key {key!r} in VM record')
                fields[key] = val
    return fields


def validate_machine_id(machine_id, context_label):
    require(bool(MACHINE_ID_RE.fullmatch(machine_id)) and machine_id != '0' * 32,
            f'{context_label} must be 32 non-zero lowercase hex characters')
    return machine_id


def verify_host_lima_config_isolation(env):
    """Refuse before limactl start if host-wide Lima default/override YAML could inject mounts or SSH agent forwarding."""
    lima_home = env.get('LIMA_HOME') or os.path.join(env.get('HOME') or os.path.expanduser('~'), '.lima')
    config_dir = os.path.join(lima_home, '_config')
    for name in ('override.yaml', 'default.yaml'):
        path = os.path.join(config_dir, name)
        require(not os.path.lexists(path),
                f'Host-wide Lima config {path} can merge mounts or SSH agent forwarding into the VM; '
                'remove it or use an isolated LIMA_HOME before running --apply')


def verify_vm_ownership(home_dir, vm, run):
    """Verify existing VM matches our exact provenance record and live /etc/machine-id."""
    record_path = vm_record_path(home_dir, vm)
    fields = parse_vm_record(record_path)
    require(fields.get('created_by') == CREATED_BY,
            f'Refusing to touch VM {vm!r}: ownership record created_by={fields.get("created_by")!r} '
            f'(expected {CREATED_BY!r})')
    require(fields.get('provider') == 'lima',
            f'Refusing to touch VM {vm!r}: ownership record provider is not lima')
    require(fields.get('name') == vm,
            f'Refusing to touch VM {vm!r}: ownership record name mismatch')
    recorded_id = validate_machine_id(fields.get('machine_id', ''),
                                      f'VM ownership record machine_id for {vm!r}')
    live_id = validate_machine_id(
        probe_output(run, lima_shell_prefix(vm, '/') + ['/bin/cat', '/etc/machine-id']).strip(),
        f'VM {vm!r} live /etc/machine-id',
    )
    require(live_id == recorded_id,
            f'VM {vm!r} live /etc/machine-id does not match recorded ownership file')
    return fields


def parse_rust_toolchain_channel(toml_text):
    """Extract pinned [toolchain] channel from committed rust-toolchain.toml."""
    in_toolchain = False
    for raw_line in toml_text.splitlines():
        line = raw_line.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('[') and line.endswith(']'):
            in_toolchain = (line == '[toolchain]')
            continue
        if in_toolchain:
            match = re.fullmatch(r'channel\s*=\s*"([^"]+)"', line)
            if match:
                channel = match.group(1)
                require(bool(TOOLCHAIN_CHANNEL_RE.fullmatch(channel)),
                        f'Invalid toolchain channel in rust-toolchain.toml: {channel!r}')
                return channel
    raise Refusal('Could not find pinned [toolchain] channel in committed rust-toolchain.toml')


def resolve_source_revision_and_toolchain(mars_source, run):
    """Resolve exact HEAD revision and committed rust-toolchain.toml channel (never working tree)."""
    rev = probe_output(run, ['git', '-C', mars_source, 'rev-parse', 'HEAD']).strip()
    require(bool(HEX40_RE.fullmatch(rev)), f'Invalid git HEAD revision: {rev!r}')
    toolchain_toml = probe_output(
        run, ['git', '-C', mars_source, 'show', f'{rev}:rust-toolchain.toml'])
    channel = parse_rust_toolchain_channel(toolchain_toml)
    return rev, channel


def version_identity(value):
    require(isinstance(value, str) and 0 < len(value) <= 4096,
            'MARS version is missing or too long')
    value = re.sub(r'\r?\n\Z', '', value).replace('\r\n', '\n')
    lines = value.split('\n')
    require(len(lines) in (4, 5),
            'MARS version requires a four- or five-line structured build identity')
    require(all(clean_text(line) for line in lines),
            'MARS version contains control characters')
    semver = (r'[0-9]+\.[0-9]+\.[0-9]+'
              r'(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
              r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')
    match = re.fullmatch(r'mars (' + semver + ')', lines[0])
    require(match is not None, 'Unrecognized MARS version output')
    header = match[1]
    package = re.fullmatch(r'package_version=(' + semver + ')', lines[1])
    revision = re.fullmatch(r'source_revision=([0-9a-f]{40})', lines[2])
    state = re.fullmatch(r'source_state=(clean)', lines[3])
    cli_tree_valid = (len(lines) == 4 or
                      re.fullmatch(r'cli_tree_sha256=(?:[0-9a-f]{64}|unknown)', lines[4]) is not None)
    require(package is not None and revision is not None and state is not None and cli_tree_valid,
            'MARS version requires valid package_version, 40-hex source_revision, and clean source_state')
    require(header == package[1], 'MARS header and package_version differ')
    return header, package[1], revision[1], state[1]


def verify_mars_help_commands(help_text, required=REQUIRED_MARS_COMMANDS):
    _, _, commands = ('\n' + help_text.replace('\r\n', '\n')).partition('\nCommands:\n')
    found = set()
    for line in commands.split('\n'):
        if not line.startswith('  '):
            break
        match = re.match(r'^  ([a-z][a-z0-9-]*)(?: {2,}|$)', line)
        if match:
            found.add(match.group(1))
    missing = [name for name in required if name not in found]
    require(not missing, 'Installed mars --help is missing required commands: ' + ', '.join(missing))


POSIX_PREBOOTSTRAP_PROBE = '''set -eu
sudo -n true
uid=$(/usr/bin/id -u)
user=$(/usr/bin/id -un)
if [ "$uid" -eq 0 ]; then
    printf 'root_user_forbidden\\n' >&2
    exit 1
fi
if [ -n "${SSH_AUTH_SOCK:-}" ]; then
    printf 'ssh_agent_forwarded\\n' >&2
    exit 1
fi
while IFS=' ' read -r _src target fstype _rest; do
    case "$target" in
        /Users|/Users/*|/mnt/mac|/mnt/mac/*|/Volumes|/Volumes/*)
            printf 'forbidden_mount_target:%s\\n' "$target" >&2
            exit 1
            ;;
    esac
    case "$fstype" in
        virtiofs|9p|fuse.sshfs|vboxsf|cifs|nfs|nfs4)
            printf 'forbidden_mount_fstype:%s:%s\\n' "$fstype" "$target" >&2
            exit 1
            ;;
    esac
done < /proc/mounts
cg=$(/usr/bin/stat -fc %T /sys/fs/cgroup)
if [ "$cg" != "cgroup2fs" ]; then
    printf 'not_cgroup2fs:%s\\n' "$cg" >&2
    exit 1
fi
printf '%s %s %s\\n' "$user" "$uid" "$HOME"
'''

USER_SESSION_VERIFY_SCRIPT = '''set -eu
uid=$1
rt="/run/user/$uid"
if [ ! -d "$rt" ]; then
    printf 'missing_runtime_dir:%s\\n' "$rt" >&2
    exit 1
fi
owner=$(/usr/bin/stat -c %u "$rt")
perm=$(/usr/bin/stat -c %a "$rt")
if [ "$owner" != "$uid" ] || [ "$perm" != "700" ]; then
    printf 'unsafe_runtime_dir:%s:%s:%s\\n' "$rt" "$owner" "$perm" >&2
    exit 1
fi
export XDG_RUNTIME_DIR="$rt"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$rt/bus"
/usr/bin/systemd-run --user --scope --collect --expand-environment=no --quiet -p Delegate=yes -- /bin/true
printf 'ok\\n'
'''

GUEST_PERSISTENT_DIRS_SCRIPT = r'''
import json
import os
import subprocess
import sys

ALLOWED_FSTYPES = {'ext4', 'xfs', 'btrfs'}
FORBIDDEN_PREFIXES = ('/Users', '/mnt/mac', '/Volumes')

def is_forbidden(path):
    return any(path == p or path.startswith(p + '/') for p in FORBIDDEN_PREFIXES)

def probe_mount(path):
    cur = path
    tail = []
    while not os.path.lexists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        tail.append(os.path.basename(cur))
        cur = parent
    real_base = os.path.realpath(cur)
    resolved = os.path.join(real_base, *reversed(tail)) if tail else real_base
    out = subprocess.run(
        ['/usr/bin/findmnt', '-n', '-o', 'FSTYPE,TARGET', '-T', real_base],
        capture_output=True, text=True, check=False, timeout=10,
    )
    if out.returncode != 0 or not out.stdout.strip():
        raise RuntimeError(f'findmnt failed for {real_base}')
    parts = out.stdout.strip().splitlines()[0].split(None, 1)
    if len(parts) != 2:
        raise RuntimeError(f'malformed findmnt output for {real_base}')
    fstype, target = parts
    if is_forbidden(resolved) or is_forbidden(target):
        raise RuntimeError(f'forbidden macOS share path: {resolved} ({target})')
    if fstype not in ALLOWED_FSTYPES:
        raise RuntimeError(f'unsupported persistent fstype {fstype!r} for {resolved}')
    return resolved, fstype, target

def reject_symlink_ancestors(path):
    cur = path
    while cur and cur != '/':
        if os.path.lexists(cur) and os.path.islink(cur):
            raise RuntimeError(f'symlink component refused in persistent path: {cur}')
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def disjoint(a, b):
    a = a.rstrip('/') or '/'
    b = b.rstrip('/') or '/'
    return not (a == b or a.startswith(b + '/') or b.startswith(a + '/'))


def check_all_disjoint(resolved_paths):
    for i in range(len(resolved_paths)):
        for j in range(i + 1, len(resolved_paths)):
            if not disjoint(resolved_paths[i], resolved_paths[j]):
                raise RuntimeError(
                    f'persistent directories overlap: {resolved_paths[i]} vs {resolved_paths[j]}')


def physical_ancestors(path):
    ids = set()
    cur = path
    while cur and not os.path.lexists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    while cur:
        st = os.lstat(cur)
        ids.add((st.st_dev, st.st_ino))
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return ids


def check_physical_separation(paths, mount_targets=None):
    existing = []
    dev_mounts = []
    for idx, p in enumerate(paths):
        cur = p
        while cur and not os.path.lexists(cur):
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        if cur and os.path.lexists(cur):
            dev = os.lstat(cur).st_dev
            if mount_targets is not None:
                dev_mounts.append((p, dev, mount_targets[idx]))
        if os.path.lexists(p):
            st = os.lstat(p)
            existing.append((p, (st.st_dev, st.st_ino)))
    seen = {}
    for p, fid in existing:
        if fid in seen:
            raise RuntimeError(f'persistent directories share physical identity: {p} vs {seen[fid]}')
        seen[fid] = p
    for p in paths:
        anc = physical_ancestors(p)
        for other_p, other_fid in existing:
            if other_p != p and other_fid in anc:
                raise RuntimeError(f'persistent directory physically nested under another: {p} under {other_p}')
    for i in range(len(dev_mounts)):
        for j in range(i + 1, len(dev_mounts)):
            p_a, dev_a, tgt_a = dev_mounts[i]
            p_b, dev_b, tgt_b = dev_mounts[j]
            if dev_a == dev_b and tgt_a != tgt_b:
                raise RuntimeError(
                    f'ambiguous same-device different-mount relationship: {p_a} ({tgt_a}) vs {p_b} ({tgt_b})')


create_mode = sys.argv[1] == '--create'
targets = sys.argv[2:]
uid = os.geteuid()
pre_checked = []
for path in targets:
    reject_symlink_ancestors(path)
    if os.path.lexists(path):
        st = os.lstat(path)
        if not os.path.isdir(path) or os.path.islink(path):
            raise RuntimeError(f'persistent path is not a regular directory: {path}')
        if st.st_uid != uid:
            raise RuntimeError(f'persistent directory is not owned by current user: {path}')
    resolved_before, fstype_before, target_before = probe_mount(path)
    if resolved_before != os.path.normpath(path):
        raise RuntimeError(f'persistent path is aliased: {path} -> {resolved_before}')
    pre_checked.append((path, resolved_before, fstype_before, target_before))
check_all_disjoint([item[1] for item in pre_checked])
check_physical_separation([item[1] for item in pre_checked], [item[3] for item in pre_checked])

results = []
for path, resolved_before, fstype_before, target_before in pre_checked:
    if create_mode:
        os.makedirs(path, mode=0o700, exist_ok=True)
        reject_symlink_ancestors(path)
        st = os.lstat(path)
        if not os.path.isdir(path) or os.path.islink(path) or st.st_uid != uid:
            raise RuntimeError(f'persistent directory ownership/type check failed after creation: {path}')
        os.chmod(path, 0o700)
        resolved_after, fstype_after, target_after = probe_mount(path)
        if resolved_after != os.path.normpath(path):
            raise RuntimeError(f'persistent path aliased after creation: {path} -> {resolved_after}')
        results.append({
            'input': path,
            'resolved': resolved_after,
            'fstype': fstype_after,
            'target': target_after,
        })
    else:
        results.append({
            'input': path,
            'resolved': resolved_before,
            'fstype': fstype_before,
            'target': target_before,
        })
check_all_disjoint([item['resolved'] for item in results])
check_physical_separation([item['resolved'] for item in results], [item['target'] for item in results])
print(json.dumps(results))
'''

GUEST_RUNTIME_IDENTITY_SCRIPT = r'''
import json
import os
import re
import stat
import sys
import tempfile
import unicodedata

config_path, identity_path, state_root, runtime_root = sys.argv[1:5]
state_file = os.path.join(state_root, 'machine-global-state-v1.json')
uid = os.geteuid()
CONFIG_MAX_BYTES = 1024 * 1024
MAX_GRACE = 31 * 24 * 60 * 60
ROOT_ID_RE = re.compile(r'^[A-Za-z0-9._-]{1,128}$')
ALLOWED_TOP_KEYS = {'version', 'state_root', 'roots', 'repository_state_root', 'supervisor_worktree_root'}
REQUIRED_TOP_KEYS = {'version', 'state_root', 'roots'}
ALLOWED_RETRYABILITY = {'requires_declared_exception', 'not_retryable'}

with open('/proc/sys/kernel/random/boot_id', 'r', encoding='utf-8') as stream:
    boot_id = stream.read().strip()


def no_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            sys.stderr.write(f'duplicate JSON key refused: {k}\n')
            sys.exit(2)
        obj[k] = v
    return obj


def reject_symlink_ancestors(path):
    cur = path
    while cur and cur != '/':
        if os.path.lexists(cur) and os.path.islink(cur):
            sys.stderr.write(f'symlink component refused in runtime path: {cur}\n')
            sys.exit(5)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def disjoint(a, b):
    a = a.rstrip('/') or '/'
    b = b.rstrip('/') or '/'
    return not (a == b or a.startswith(b + '/') or b.startswith(a + '/'))


def check_safe_canonical_dir(path, label):
    if not isinstance(path, str) or not path.startswith('/'):
        sys.stderr.write(f'{label} must be an absolute path string\n')
        sys.exit(2)
    reject_symlink_ancestors(path)
    if not os.path.isdir(path) or os.path.islink(path):
        sys.stderr.write(f'{label} is missing or not a directory\n')
        sys.exit(3)
    real = os.path.realpath(path)
    st = os.lstat(real)
    if real != path or st.st_uid != uid or (st.st_mode & 0o022) != 0:
        sys.stderr.write(f'{label} failed canonical/owner-private check\n')
        sys.exit(2)
    return real, st


def read_private_json(path, label):
    reject_symlink_ancestors(path)
    st = os.lstat(path)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1 or
            st.st_size > CONFIG_MAX_BYTES or (st.st_mode & 0o022) != 0):
        raise RuntimeError(f'{label} failed metadata/size/ownership check')
    with open(path, 'r', encoding='utf-8') as stream:
        text = stream.read()
    return json.loads(text, object_pairs_hook=no_duplicate_keys), text


def make_runtime_private(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        live = os.fstat(fd)
        if (live.st_dev, live.st_ino, live.st_uid) != (expected.st_dev, expected.st_ino, uid):
            raise RuntimeError('runtime root identity changed before private-mode repair')
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def write_new_json(path, payload):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(payload, stream, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def validate_protected_path(entry, enclosing_root_id):
    if not isinstance(entry, dict) or set(entry.keys()) != {'coordinate', 'retryability'}:
        sys.stderr.write('protected path entry has invalid schema\n')
        sys.exit(2)
    if entry.get('retryability') not in ALLOWED_RETRYABILITY:
        sys.stderr.write('protected path retryability is invalid\n')
        sys.exit(2)
    coord = entry.get('coordinate')
    if not isinstance(coord, dict) or set(coord.keys()) != {'root_id', 'relative'}:
        sys.stderr.write('protected path coordinate has invalid schema\n')
        sys.exit(2)
    if coord.get('root_id') != enclosing_root_id:
        sys.stderr.write('protected path root_id does not match enclosing root\n')
        sys.exit(2)
    rel = coord.get('relative')
    if (not isinstance(rel, str) or not rel or len(rel.encode('utf-8')) > 4096 or
            rel.startswith('/') or rel.endswith('/') or
            any(unicodedata.category(ch) == 'Cc' for ch in rel)):
        sys.stderr.write('protected path relative coordinate is invalid\n')
        sys.exit(2)
    parts = rel.split('/')
    if len(parts) > 256 or any(p in ('', '.', '..') for p in parts):
        sys.stderr.write('protected path relative coordinate has invalid components\n')
        sys.exit(2)


reject_symlink_ancestors(runtime_root)
state_real, state_stat = check_safe_canonical_dir(state_root, 'state_root')

config_exists = os.path.lexists(config_path)
state_exists = os.path.lexists(state_file)
identity_exists = os.path.lexists(identity_path)

if config_exists or state_exists or identity_exists:
    if not config_exists:
        sys.stderr.write('existing machine-global state without regular config file\n')
        sys.exit(2)
    if not identity_exists or not stat.S_ISREG(os.lstat(identity_path).st_mode):
        sys.stderr.write('existing machine-global config/state without regular runtime identity sidecar; use a fresh state/config/runtime set\n')
        sys.exit(2)
    cfg, cfg_text = read_private_json(config_path, 'machine-global config')
    recorded, identity_text = read_private_json(identity_path, 'runtime identity sidecar')
    if (not isinstance(recorded, dict) or type(recorded.get('schema')) is not int or
            recorded.get('schema') != 1 or
            not isinstance(recorded.get('boot_id'), str) or
            not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', recorded['boot_id']) or
            recorded.get('canonical_path') != runtime_root or
            type(recorded.get('device')) is not int or
            type(recorded.get('inode')) is not int):
        raise RuntimeError('runtime identity sidecar has invalid schema or runtime path drift')
    if not isinstance(cfg, dict):
        raise RuntimeError('existing machine-global.json must be an object')
    previous_state = cfg.get('state_root')
    if previous_state not in (state_root, state_root + '-boot-' + recorded['boot_id']):
        raise RuntimeError('existing machine-global.json state_root drift refused')
    state_real, state_stat = check_safe_canonical_dir(previous_state, 'state_root')
    recovering = recorded['boot_id'] != boot_id
    if (not isinstance(cfg, dict) or
            not REQUIRED_TOP_KEYS.issubset(cfg.keys()) or
            not set(cfg.keys()).issubset(ALLOWED_TOP_KEYS) or
            type(cfg.get('version')) is not int or cfg.get('version') != 1 or
            cfg.get('state_root') != state_real or
            not isinstance(cfg.get('roots'), list) or
            not (1 <= len(cfg['roots']) <= 128)):
        sys.stderr.write('existing machine-global.json failed schema or state_root validation\n')
        sys.exit(2)
    if recovering and (len(cfg['roots']) != 1 or
                       cfg.get('repository_state_root') is not None or
                       cfg.get('supervisor_worktree_root') is not None):
        raise RuntimeError('reboot recovery requires a setup-managed runtime-only config; preserve custom state for manual recovery')
    physical_bindings = [(state_real, (state_stat.st_dev, state_stat.st_ino), 'state_root')]
    for opt_key in ('repository_state_root', 'supervisor_worktree_root'):
        opt_val = cfg.get(opt_key)
        if opt_val is not None:
            o_real, o_stat = check_safe_canonical_dir(opt_val, opt_key)
            o_id = (o_stat.st_dev, o_stat.st_ino)
            for prior_path, prior_id, prior_label in physical_bindings:
                if not disjoint(o_real, prior_path) or o_id == prior_id:
                    sys.stderr.write(f'{opt_key} overlaps {prior_label}\n')
                    sys.exit(2)
            physical_bindings.append((o_real, o_id, opt_key))
    seen_ids = set()
    runtime_entries = []
    for root in cfg['roots']:
        if (not isinstance(root, dict) or
                set(root.keys()) != {'id', 'path', 'protected_paths', 'quarantine_grace_seconds'}):
            sys.stderr.write('existing machine-global.json root entry has invalid schema fields\n')
            sys.exit(2)
        rid = root.get('id')
        rpath = root.get('path')
        grace = root.get('quarantine_grace_seconds')
        protected = root.get('protected_paths')
        if (not isinstance(rid, str) or not ROOT_ID_RE.fullmatch(rid) or
                rid in ('.', '..') or rid in seen_ids or
                type(grace) is not int or not (1 <= grace <= MAX_GRACE) or
                not isinstance(protected, list) or len(protected) > 4096):
            sys.stderr.write('existing machine-global.json root entry failed field bounds validation\n')
            sys.exit(2)
        for p_entry in protected:
            validate_protected_path(p_entry, rid)
        if rid == 'runtime' and rpath != runtime_root:
            raise RuntimeError('declared runtime path drift refused')
        if recovering and rid == 'runtime' and not os.path.lexists(rpath):
            # Only the transient directory may be absent after a verified reboot.
            seen_ids.add(rid)
            runtime_entries.append((rpath, None))
            continue
        r_real, r_stat = check_safe_canonical_dir(rpath, f'declared root {rid}')
        r_id = (r_stat.st_dev, r_stat.st_ino)
        for prior_path, prior_id, prior_label in physical_bindings:
            if not disjoint(r_real, prior_path) or r_id == prior_id:
                sys.stderr.write(f'declared root {rid} overlaps {prior_label}\n')
                sys.exit(2)
        physical_bindings.append((r_real, r_id, f'declared root {rid}'))
        seen_ids.add(rid)
        if rid == 'runtime':
            runtime_entries.append((r_real, r_stat))
    if len(runtime_entries) != 1:
        sys.stderr.write('existing machine-global.json missing unique runtime root declaration\n')
        sys.exit(2)
    rt_real, rt_stat = runtime_entries[0]
    if recovering:
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', boot_id):
            raise RuntimeError('invalid live boot identity')
        if rt_stat is not None and os.listdir(rt_real):
            raise RuntimeError('reboot recovery refuses nonempty runtime root; retained evidence must be preserved')
        fresh_state = state_root + '-boot-' + boot_id
        if os.path.lexists(fresh_state):
            raise RuntimeError('reboot recovery refuses existing fresh state root')
        # Keep the old state in place, including claims and retention evidence.
        # Snapshot its config/identity before publishing a fresh binding set.
        evidence = tempfile.mkdtemp(prefix='runtime-reprovision-', dir=os.path.dirname(config_path))
        for name, text in (('machine-global.json', cfg_text),
                           ('machine-global-runtime-identity.json', identity_text)):
            fd = os.open(os.path.join(evidence, name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                stream.write(text)
                stream.flush()
                os.fsync(stream.fileno())
        os.mkdir(fresh_state, mode=0o700)
        if rt_stat is None:
            os.mkdir(runtime_root, mode=0o700)
        rt_real, rt_stat = check_safe_canonical_dir(runtime_root, 'runtime_root')
        make_runtime_private(rt_real, rt_stat)
        cfg['state_root'] = fresh_state
        fresh_identity = {'schema': 1, 'canonical_path': rt_real, 'boot_id': boot_id,
                          'device': rt_stat.st_dev, 'inode': rt_stat.st_ino}
        # A partial publication remains fail-closed in both setup and run.
        cfg_stage = os.path.join(evidence, 'new-config.json')
        id_stage = os.path.join(evidence, 'new-identity.json')
        write_new_json(cfg_stage, cfg)
        write_new_json(id_stage, fresh_identity)
        os.replace(cfg_stage, config_path)
        os.replace(id_stage, identity_path)
        print(json.dumps({'status': 'reprovisioned_after_reboot', 'boot_id': boot_id,
                          'canonical_path': rt_real, 'state_root': fresh_state,
                          'previous_state_root': state_real, 'retained_evidence': evidence}))
        sys.exit(0)
    if (recorded.get('canonical_path') != rt_real or
            recorded.get('boot_id') != boot_id or
            recorded.get('device') != rt_stat.st_dev or
            recorded.get('inode') != rt_stat.st_ino):
        sys.stderr.write('declared runtime root identity changed (reboot, config drift, or replacement); satisfy Release the runtime and use a fresh config/state/runtime set\n')
        sys.exit(4)
    make_runtime_private(rt_real, rt_stat)
    print(json.dumps({'status': 'verified_existing', 'boot_id': boot_id, 'canonical_path': rt_real}))
    sys.exit(0)

if not os.path.lexists(runtime_root):
    os.mkdir(runtime_root, mode=0o700)
rt_real, rt_stat = check_safe_canonical_dir(runtime_root, 'runtime_root')
reject_symlink_ancestors(runtime_root)
make_runtime_private(rt_real, rt_stat)
rt_real = os.path.realpath(runtime_root)
if rt_real != runtime_root or not disjoint(rt_real, state_real):
    sys.stderr.write('resolved runtime root is aliased or overlaps state_root\n')
    sys.exit(5)
rt_stat = os.lstat(rt_real)
cfg_payload = {
    'version': 1,
    'state_root': state_real,
    'roots': [{
        'id': 'runtime',
        'path': rt_real,
        'protected_paths': [],
        'quarantine_grace_seconds': 86400,
    }],
}
id_payload = {
    'schema': 1,
    'canonical_path': rt_real,
    'boot_id': boot_id,
    'device': rt_stat.st_dev,
    'inode': rt_stat.st_ino,
}
fd_cfg = os.open(config_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
with os.fdopen(fd_cfg, 'w', encoding='utf-8') as stream:
    json.dump(cfg_payload, stream, indent=2)
    stream.write('\n')
fd_id = os.open(identity_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
with os.fdopen(fd_id, 'w', encoding='utf-8') as stream:
    json.dump(id_payload, stream, indent=2)
    stream.write('\n')
print(json.dumps({'status': 'created', 'boot_id': boot_id, 'canonical_path': rt_real, 'device': rt_stat.st_dev, 'inode': rt_stat.st_ino}))
'''


def check_two_manager_clearance(vm, run):
    """Query BOTH user and system systemd managers with exact qualification flags."""
    user_argv = (lima_shell_prefix(vm, '/') +
                 ['/usr/bin/systemctl', '--user', 'list-units'] +
                 list(UNIT_PATTERNS) + list(SYSTEMCTL_LIST_FLAGS))
    system_argv = (lima_shell_prefix(vm, '/') +
                   ['/usr/bin/systemctl', 'list-units'] +
                   list(UNIT_PATTERNS) + list(SYSTEMCTL_LIST_FLAGS))
    for label, argv in (('user', user_argv), ('system', system_argv)):
        result = run(argv, capture=True, timeout=15)
        require(result.returncode == 0 and isinstance(result.stdout, str),
                f'Failed to query guest {label} systemd manager for leftover units')
        stripped = result.stdout.strip()
        if stripped:
            raise Refusal(
                f'Leftover MARS units in guest {label} systemd manager: '
                + stripped.splitlines()[0]
            )


def run_posix_prebootstrap(vm, run):
    out = probe_output(
        run, lima_shell_prefix(vm, '/') + ['/bin/sh', '-c', POSIX_PREBOOTSTRAP_PROBE])
    parts = out.strip().split()
    require(len(parts) == 3 and parts[1].isdigit() and int(parts[1]) > 0,
            f'Unexpected guest prebootstrap identity output: {out!r}')
    guest_user, guest_uid, guest_home = parts[0], int(parts[1]), parts[2]
    require(guest_home.startswith('/') and not is_macos_share_path(guest_home),
            f'Guest home must be guest-private: {guest_home!r}')
    return guest_user, guest_uid, guest_home


def ensure_nonroot_linger_and_user_session(vm, guest_user, guest_uid, run):
    require(guest_uid > 0 and clean_text(guest_user) and guest_user != 'root',
            'Refusing to enable linger for root or invalid guest user')
    res = run(lima_shell_prefix(vm, '/') +
              ['sudo', '-n', '/usr/bin/loginctl', 'enable-linger', '--', guest_user],
              capture=True, timeout=20)
    require(res.returncode == 0,
            f'Failed to enable systemd user lingering for {guest_user}')
    linger_val = probe_output(
        run, lima_shell_prefix(vm, '/') +
        ['/usr/bin/loginctl', 'show-user', str(guest_uid), '-p', 'Linger', '--value']).strip()
    require(linger_val == 'yes',
            f'Expected Linger=yes for guest uid {guest_uid}, observed {linger_val!r}')
    verify_res = run(
        lima_shell_prefix(vm, '/') +
        ['/bin/sh', '-c', USER_SESSION_VERIFY_SCRIPT, 'mars-macos-setup', str(guest_uid)],
        capture=True, timeout=20)
    require(verify_res.returncode == 0 and isinstance(verify_res.stdout, str) and
            verify_res.stdout.strip() == 'ok',
            'Guest systemd user session verification failed: '
            + (verify_res.stderr or verify_res.stdout or 'unknown').strip())


def install_guest_apt_packages(vm, run):
    unit = make_scope_unit('apt')
    apt_script = (
        'set -eu; '
        'DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get update -qq; '
        'DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get install -y -qq ' +
        ' '.join(REQUIRED_APT_PACKAGES)
    )
    res = run(lima_shell_prefix(vm, '/') +
              ['sudo', '-n', '/usr/bin/systemd-run', '--scope', '--collect', '--expand-environment=no',
               f'--unit={unit}', '--quiet', '--', '/bin/sh', '-c', apt_script],
              capture=True, timeout=600)
    require(res.returncode == 0,
            'Guest apt-get installation failed: ' + (res.stderr or '').strip())
    return unit


def verify_and_create_persistent_dirs(vm, state_root, config_dir, mars_src, runtime_root, run):
    # Reboot recovery creates a sibling of state_root. Verify its parent is
    # guest-local persistent storage too, even if state_root is a mount point.
    probe_output(
        run, lima_shell_prefix(vm, '/') +
        ['/usr/bin/python3', '-I', '-c', GUEST_PERSISTENT_DIRS_SCRIPT,
         '--check', os.path.dirname(state_root)], timeout=30)
    output = probe_output(
        run,
        lima_shell_prefix(vm, '/') +
        ['/usr/bin/python3', '-I', '-c', GUEST_PERSISTENT_DIRS_SCRIPT, '--create',
         state_root, config_dir, mars_src],
        timeout=30,
    )
    try:
        entries = json.loads(output)
    except ValueError as exc:
        raise Refusal('Malformed persistent directory validation output') from exc
    require(isinstance(entries, list) and len(entries) == 3,
            'Unexpected persistent directory validation count')
    resolved = {e['input']: e['resolved'] for e in entries}
    r_state = resolved[state_root]
    r_cfg = resolved[config_dir]
    r_src = resolved[mars_src]
    check_separation(r_state, r_cfg, 'Resolved state_root overlaps resolved config_dir')
    check_separation(r_state, r_src, 'Resolved state_root overlaps resolved mars_src')
    check_separation(r_state, runtime_root, 'Resolved state_root overlaps runtime_root')
    check_separation(r_cfg, r_src, 'Resolved config_dir overlaps resolved mars_src')
    check_separation(r_cfg, runtime_root, 'Resolved config_dir overlaps runtime_root')
    check_separation(r_src, runtime_root, 'Resolved mars_src overlaps runtime_root')
    return entries


def verify_or_create_machine_global(vm, config_path, identity_path, state_root, runtime_root, run):
    res = run(lima_shell_prefix(vm, '/') +
              ['/usr/bin/python3', '-I', '-c', GUEST_RUNTIME_IDENTITY_SCRIPT,
               config_path, identity_path, state_root, runtime_root],
              capture=True, timeout=20)
    require(res.returncode == 0,
            'Guest machine-global runtime identity check failed: '
            + (res.stderr or res.stdout or 'unknown').strip())
    return json.loads(res.stdout)


def resolve_guest_rustup(vm, guest_home, run):
    candidates = [f'{guest_home}/.cargo/bin/rustup', '/usr/bin/rustup']
    for candidate in candidates:
        res = run(lima_shell_prefix(vm, '/') + ['/usr/bin/test', '-x', candidate],
                  capture=True, timeout=10)
        if res.returncode == 0:
            return candidate
    return None


RUSTUP_BOOTSTRAP_INNER = (
    'set -eu; '
    'curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs '
    '| sh -s -- -y --no-modify-path --profile minimal --default-toolchain "$1"'
)

RUSTUP_BOOTSTRAP_OUTER = (
    'set -eu; '
    'export XDG_RUNTIME_DIR="/run/user/$1"; '
    'export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"; '
    'exec /usr/bin/systemd-run --user --scope --collect --expand-environment=no --unit="$2" '
    '--quiet -p Delegate=yes -- /bin/sh -c "$3" mars-rustup-install "$4"'
)


def ensure_guest_rustup_and_toolchain(vm, guest_home, guest_uid, channel, run):
    rustup_bin = resolve_guest_rustup(vm, guest_home, run)
    rustup_units = []
    if rustup_bin is None:
        unit = make_scope_unit('rustup')
        rustup_units.append(unit)
        res = run(lima_shell_prefix(vm, '/') +
                  ['/bin/sh', '-c', RUSTUP_BOOTSTRAP_OUTER, 'mars-macos-setup',
                   str(guest_uid), unit, RUSTUP_BOOTSTRAP_INNER, channel],
                  capture=True, timeout=600)
        require(res.returncode == 0,
                'Guest rustup bootstrap failed: ' + (res.stderr or '').strip())
        rustup_bin = resolve_guest_rustup(vm, guest_home, run)
        require(rustup_bin is not None, 'rustup executable not found after bootstrap')

    tc_unit = make_scope_unit('rustup')
    rustup_units.append(tc_unit)
    tc_script = (
        'set -eu; '
        'export XDG_RUNTIME_DIR="/run/user/$1"; '
        'export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"; '
        'exec /usr/bin/systemd-run --user --scope --collect --expand-environment=no --unit="$2" '
        '--quiet -p Delegate=yes -- "$3" toolchain install "$4" --profile minimal '
        '--component clippy --component rustfmt'
    )
    res = run(lima_shell_prefix(vm, '/') +
              ['/bin/sh', '-c', tc_script, 'mars-macos-setup',
               str(guest_uid), tc_unit, rustup_bin, channel],
              capture=True, timeout=600)
    require(res.returncode == 0,
            f'Guest rustup toolchain install {channel!r} failed: ' + (res.stderr or '').strip())
    return rustup_bin, rustup_units


GUEST_DIRECTORY_EXCHANGE = r'''
def exchange(left, right):
    # Linux renameat2(RENAME_EXCHANGE) also replaces a nonempty directory
    # without making its published pathname temporarily disappear.
    renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    if renameat2(-100, os.fsencode(left), -100, os.fsencode(right), 2) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(right))


'''

# The guest user already has passwordless sudo. Publication pins the toolchain
# version reported by rustup into the root-owned /opt/rust tree. The dedicated
# bin directory publishes cargo, rustc, rustdoc, rustfmt, cargo-fmt,
# clippy-driver, and cargo-clippy when installed.
GUEST_PUBLISH_RUST_SCRIPT = r'''
import ctypes
import fcntl
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile

root_uid, root_gid = 0, 0
sysroots = Path('/opt/rust/toolchains')
rust_bin = Path('/opt/rust/bin')
source, toolchain_id, channel, guest_uid = sys.argv[1:]
source = Path(source)
guest_uid = int(guest_uid)
guest_gid = pwd.getpwuid(guest_uid).pw_gid
required = ('cargo', 'rustc', 'rustdoc')
optional = ('rustfmt', 'cargo-fmt', 'clippy-driver', 'cargo-clippy')
published = sysroots / toolchain_id
directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def safe_metadata(info):
    return (info.st_uid == root_uid and info.st_gid == root_gid
            and not info.st_mode & 0o7022)


def ensure_system_dir(path):
    if path != path.parent:
        ensure_system_dir(path.parent)
    if path in (sysroots.parent, sysroots, rust_bin):
        path.mkdir(mode=0o755, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or not safe_metadata(info):
        raise RuntimeError(f'unsafe system Rust publication directory: {path}')


def open_directory(fd, parts):
    # Open every ancestor without following symlinks, then pin the directory.
    try:
        for part in parts:
            child_fd = os.open(part, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = child_fd
        return os.dup(fd)
    finally:
        os.close(fd)


def copy_sysroot(fd, dest=None):
    """Validate the source tree, and copy without preserving privileged metadata."""
    if os.fstat(fd).st_uid != guest_uid:
        raise RuntimeError('Rust sysroot directory is not guest-user-owned')
    if dest is not None:
        dest.mkdir(mode=0o755)
    for name in os.listdir(fd):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child_fd = os.open(name, directory_flags, dir_fd=fd)
            try:
                copy_sysroot(child_fd, dest / name if dest is not None else None)
            finally:
                os.close(child_fd)
        elif stat.S_ISREG(info.st_mode) and info.st_uid == guest_uid:
            if dest is None:
                continue
            target = dest / name
            file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(file_fd, 'rb') as stream:
                opened = os.fstat(stream.fileno())
                if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != guest_uid
                        or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
                    raise RuntimeError(f'Rust sysroot entry changed during copy: {name}')
                with target.open('xb') as output:
                    shutil.copyfileobj(stream, output)
            target.chmod(0o755 if opened.st_mode & 0o111 else 0o644)
        else:
            raise RuntimeError(f'unsafe Rust sysroot entry: {name}')


def tool_names(path):
    for subdir in ('bin', 'lib', 'libexec', 'share'):
        if not stat.S_ISDIR((path / subdir).lstat().st_mode):
            raise RuntimeError(f'unsafe Rust sysroot directory: {path / subdir}')
    tools = []
    for tool in required + optional:
        executable = path / 'bin' / tool
        if tool in optional and not os.path.lexists(executable):
            continue
        info = executable.lstat()
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
            raise RuntimeError(f'unsafe Rust toolchain executable: {executable}')
        tools.append(tool)
    return tools


def versions(bin_dir):
    # Never execute a guest-user-supplied binary as root, even for verification.
    return {
        tool: subprocess.check_output(
            ['/usr/bin/env', '-i', 'PATH=/opt/rust/bin:/usr/bin:/bin',
             'HOME=/nonexistent', tool if bin_dir == rust_bin else str(bin_dir / tool), '--version'],
            cwd='/', user=guest_uid, group=guest_gid, extra_groups=[],
            text=True, timeout=20).strip()
        for tool in ('cargo', 'rustc')
    }


def components(sysroot_fd, owner):
    # The guest can change its tree during publication. Read only a regular
    # owner-matched manifest reached through the already opened sysroot.
    try:
        rustlib_fd = open_directory(os.dup(sysroot_fd), ('lib', 'rustlib'))
        try:
            fd = os.open('components', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=rustlib_fd)
        finally:
            os.close(rustlib_fd)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as manifest:
        info = os.fstat(manifest.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner:
            raise RuntimeError('unsafe Rust component manifest')
        return manifest.read()


def published_components(path):
    fd = os.open(path, directory_flags)
    try:
        return components(fd, root_uid)
    finally:
        os.close(fd)


''' + GUEST_DIRECTORY_EXCHANGE + r'''
def set_link(tool, target, staging):
    link = rust_bin / tool
    if target is None:
        link.unlink()
    else:
        temp = staging / tool
        temp.symlink_to(target)
        temp.replace(link)


def publish(source_fd):
    copy_sysroot(source_fd)
    tools = tool_names(source)
    expected = versions(source / 'bin')
    expected_components = components(source_fd, guest_uid)
    pinned = re.match(r'^\d+\.\d+\.\d+(?=$|-)', channel)
    if pinned and any(value.split()[:2] != [tool, pinned[0]] for tool, value in expected.items()):
        raise RuntimeError(f'Rust sysroot versions do not match pinned channel {channel}')

    had_sysroot = os.path.lexists(published)
    if had_sysroot:
        info = published.lstat()
        if not stat.S_ISDIR(info.st_mode) or not safe_metadata(info):
            raise RuntimeError(f'unsafe published Rust sysroot: {published}')

    previous = {}
    desired = {}
    for entry in rust_bin.iterdir():
        if entry.name not in required + optional:
            raise RuntimeError(f'unexpected entry in Rust publication directory: {entry}')
    for tool in required + optional:
        link = rust_bin / tool
        previous[tool] = None
        if os.path.lexists(link):
            info = link.lstat()
            target = Path(os.readlink(link)) if stat.S_ISLNK(info.st_mode) else None
            if (target is None or info.st_uid != root_uid or info.st_gid != root_gid
                    or target.parent.parent.parent != sysroots
                    or target.parent.name != 'bin' or target.name != tool
                    or not re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z._-]*', target.parent.parent.name)):
                raise RuntimeError(f'refusing to replace unmanaged Rust executable: {link}')
            previous[tool] = target
        desired[tool] = published / 'bin' / tool if tool in tools else None

    copy_needed = True
    if had_sysroot:
        # Check every entry before trusting the publication or retiring its tree.
        for path in published.rglob('*'):
            info = path.lstat()
            if not safe_metadata(info) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise RuntimeError(f'unsafe published Rust sysroot entry: {path}')
        try:
            copy_needed = (tool_names(published) != tools
                           or published_components(published) != expected_components
                           or versions(published / 'bin') != expected)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass  # Repair a stale or incomplete publication from the pinned source.

    if not copy_needed and previous == desired and versions(rust_bin) == expected:
        return

    # Stage outside the public bin directory so PATH only exposes published tools.
    with tempfile.TemporaryDirectory(prefix='.rust-links-', dir=rust_bin.parent) as link_stage:
        link_stage = Path(link_stage)
        tree_stage = Path(tempfile.mkdtemp(prefix='.rust-', dir=sysroots))
        staged = tree_stage / 'sysroot'
        published_new = False
        keep_tree_stage = False
        changed = []
        try:
            if copy_needed:
                copy_sysroot(source_fd, staged)
                if tool_names(staged) != tools:
                    raise RuntimeError('Rust sysroot executables changed during copy')
                if published_components(staged) != expected_components:
                    raise RuntimeError('Rust sysroot components changed during copy')
                # Permit the unprivileged version probe to traverse the staging dir.
                tree_stage.chmod(0o755)
                if versions(staged / 'bin') != expected:
                    raise RuntimeError('staged Rust toolchain version mismatch')
                if had_sysroot:
                    exchange(staged, published)
                else:
                    staged.rename(published)
                published_new = True
            for tool, target in desired.items():
                if target != previous[tool]:
                    set_link(tool, target, link_stage)
                    changed.append(tool)
            if versions(rust_bin) != expected:
                raise RuntimeError('published Rust toolchain version mismatch')
        except Exception as error:
            restore_errors = []
            for tool in reversed(changed):
                try:
                    set_link(tool, previous[tool], link_stage)
                except Exception as restore_error:
                    restore_errors.append(f'restore {rust_bin / tool}: {restore_error}')
            if published_new:
                try:
                    if had_sysroot:
                        exchange(staged, published)
                    else:
                        published.rename(staged)
                except Exception as restore_error:
                    keep_tree_stage = had_sysroot
                    recovery = f' (previous sysroot retained at {staged})' if had_sysroot else ''
                    restore_errors.append(f'restore {published}: {restore_error}{recovery}')
            if restore_errors:
                raise RuntimeError('Rust publication rollback failed: ' + '; '.join(restore_errors)) from error
            raise
        finally:
            if not keep_tree_stage:
                shutil.rmtree(tree_stage)


os.umask(0o022)
source_fd = open_directory(os.open(source.anchor, directory_flags), source.parts[1:])
try:
    ensure_system_dir(sysroots)
    ensure_system_dir(rust_bin)
    if stat.S_IMODE(rust_bin.lstat().st_mode) != 0o755:
        raise RuntimeError(f'Rust publication directory must have mode 0755: {rust_bin}')
    lock_fd = os.open(sysroots, directory_flags)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        publish(source_fd)
    finally:
        os.close(lock_fd)
finally:
    os.close(source_fd)
'''


def publish_guest_rust_toolchain(vm, guest_home, guest_uid, rustup_bin, channel, run):
    rustc = linux_private_path(probe_output(
        run, lima_shell_prefix(vm, '/') + [rustup_bin, 'which', '--toolchain', channel, 'rustc'],
    ).strip(), 'Guest rustup rustc executable')
    sysroot_base = f'{guest_home}/.rustup/toolchains'
    toolchain_id, sep, executable = rustc[len(sysroot_base) + 1:].partition('/')
    require(rustc.startswith(sysroot_base + '/') and sep and executable == 'bin/rustc'
            and bool(re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z._-]*', toolchain_id))
            and (toolchain_id == channel or toolchain_id.startswith(channel + '-')),
            f'Guest rustup rustc is outside the pinned toolchain sysroot: {rustc!r}')
    unit = make_scope_unit('rust-publish')
    res = run(
        lima_shell_prefix(vm, '/') +
        ['sudo', '-n', '/usr/bin/systemd-run', '--scope', '--collect', '--expand-environment=no',
         f'--unit={unit}', '--quiet', '--', '/usr/bin/python3', '-I', '-c',
         GUEST_PUBLISH_RUST_SCRIPT, f'{sysroot_base}/{toolchain_id}', toolchain_id, channel, str(guest_uid)],
        capture=True, timeout=600)
    require(res.returncode == 0,
            f'Failed to publish or verify guest Rust toolchain {toolchain_id}: '
            + (res.stderr or res.stdout or 'unknown').strip())


CARGO_CREDENTIAL_NAMES = ('credentials', 'credentials.toml', '.credentials', '.credentials.toml')


def validate_cargo_vendor(source, archive=None):
    """Optionally pack the validated files, opening them relative to pinned directories."""
    require(os.path.isabs(source), '--publish-cargo-vendor requires an absolute path')
    require(hasattr(os, 'fwalk'), 'Cargo vendor publication requires POSIX directory traversal')
    source = os.fspath(source).rstrip('/') or '/'
    require(stat.S_ISDIR(os.lstat(source).st_mode), 'Cargo vendor source must be a non-symlink directory')
    found_crate = False

    def fail(error):
        raise error

    for directory, dirs, files, fd in os.fwalk(source, onerror=fail, follow_symlinks=False):
        relative = os.path.relpath(directory, source)
        for name in dirs + files:
            require(name not in CARGO_CREDENTIAL_NAMES, f'Forbidden Cargo credential entry: {name}')
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            is_dir = stat.S_ISDIR(info.st_mode)
            require(is_dir or stat.S_ISREG(info.st_mode),
                    f'Cargo vendor symlink or special file refused: {name}')
            if not is_dir and name == 'Cargo.toml' and relative != '.' and '/' not in relative:
                found_crate = True
            if archive is None:
                continue
            entry = tarfile.TarInfo(os.path.normpath(os.path.join('vendor', relative, name)))
            if is_dir:
                entry.type = tarfile.DIRTYPE
                archive.addfile(entry)
            else:
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                with os.fdopen(os.open(name, flags, dir_fd=fd), 'rb') as stream:
                    opened = os.fstat(stream.fileno())
                    require(stat.S_ISREG(opened.st_mode) and os.path.samestat(info, opened),
                            f'Cargo vendor file changed during copy: {name}')
                    entry.size = opened.st_size
                    archive.addfile(entry, stream)
    require(found_crate, 'Cargo vendor source must contain a crate directory with Cargo.toml')


GUEST_PUBLISH_CARGO_SCRIPT = r'''
import ctypes
import fcntl
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

root_uid, root_gid = 0, 0
guest_uid = int(sys.argv[1])
guest_gid = pwd.getpwuid(guest_uid).pw_gid
published = Path('/opt/rust/cargo')
credentials = sys.argv[2:]
config = """[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/opt/rust/cargo/vendor"

[net]
offline = true
"""


''' + GUEST_DIRECTORY_EXCHANGE + r'''
def require_safe_directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != root_uid
            or info.st_gid != root_gid or info.st_mode & 0o7022):
        raise RuntimeError(f'unsafe Cargo publication directory: {path}')


def populate(stage):
    # Never let archive paths, links, owners or modes control privileged extraction.
    (stage / 'vendor').mkdir(mode=0o755)
    (stage / 'vendor').chmod(0o755)
    with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
        for entry in archive:
            if entry.name == 'complete':
                break
            path = Path(entry.name)
            if (not path.is_relative_to('vendor') or '..' in path.parts
                    or any(part in credentials for part in path.parts)):
                raise RuntimeError('unsafe Cargo vendor path')
            target = stage / path
            if entry.isdir():
                target.mkdir(mode=0o755)
                target.chmod(0o755)
            elif entry.isreg():
                with archive.extractfile(entry) as stream, target.open('xb') as output:
                    shutil.copyfileobj(stream, output)
                    os.fchmod(output.fileno(), 0o644)
            else:
                raise RuntimeError('unsafe Cargo vendor entry')
        else:
            raise RuntimeError('incomplete Cargo vendor transfer')
    (stage / 'config.toml').write_text(config, encoding='utf-8')
    (stage / 'config.toml').chmod(0o644)
    stage.chmod(0o755)


def verify():
    # Read the actual publication without root privileges or the guest user's HOME.
    subprocess.run(
        ['/usr/bin/env', '-i', 'PATH=/opt/rust/bin:/usr/bin:/bin', 'HOME=/nonexistent',
         'CARGO_HOME=/opt/rust/cargo', '/usr/bin/python3', '-I', '-c',
         'import os, pathlib; home = pathlib.Path(os.environ["CARGO_HOME"]); '
         '(home / "config.toml").read_bytes(); next(home.glob("vendor/*/Cargo.toml")).read_bytes()'],
        cwd='/', user=guest_uid, group=guest_gid, extra_groups=[], check=True, timeout=20)


def publish():
    existing = os.path.lexists(published)
    if existing:
        require_safe_directory(published)
        if {entry.name for entry in published.iterdir()} != {'config.toml', 'vendor'}:
            raise RuntimeError('refusing to replace an unrecognized Cargo home')
        require_safe_directory(published / 'vendor')
        if not stat.S_ISREG((published / 'config.toml').lstat().st_mode):
            raise RuntimeError('unsafe previous Cargo config')
    stage = Path(tempfile.mkdtemp(prefix='.cargo-stage-', dir=published.parent))
    retain_backup = False
    try:
        populate(stage)
        if existing:
            exchange(stage, published)
        else:
            stage.rename(published)
        try:
            verify()
        except Exception:
            if existing:
                try:
                    exchange(stage, published)
                except Exception as error:
                    retain_backup = True
                    raise RuntimeError(f'Cargo rollback failed, previous cache retained at {stage}') from error
            else:
                published.rename(stage)
            raise
    finally:
        if not retain_backup and os.path.lexists(stage):
            shutil.rmtree(stage)


# Newly created entries inherit root:root. Refuse setgid parents and never
# restore ownership or permissions from the host archive.
if (os.geteuid(), os.getegid()) != (root_uid, root_gid):
    raise RuntimeError('Cargo publication requires root:root')
os.umask(0o022)
for parent in reversed(published.parents):
    require_safe_directory(parent)
lock = os.open(published.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    publish()
finally:
    os.close(lock)
'''


def publish_guest_cargo_vendor(vm, source, guest_uid, run):
    # Keep large vendor trees off the command line and out of host memory.
    with tempfile.TemporaryFile() as transfer:
        with tarfile.open(fileobj=transfer, mode='w') as archive:
            validate_cargo_vendor(source, archive)
            archive.addfile(tarfile.TarInfo('complete'))
        transfer.seek(0)
        unit = make_scope_unit('cargo-publish')
        result = run(
            lima_shell_prefix(vm, '/') +
            ['sudo', '-n', '/usr/bin/systemd-run', '--scope', '--collect', '--expand-environment=no',
             f'--unit={unit}', '--quiet', '--', '/usr/bin/python3', '-I', '-c',
             GUEST_PUBLISH_CARGO_SCRIPT, str(guest_uid), *CARGO_CREDENTIAL_NAMES],
            capture=True, timeout=600, stdin_file=transfer)
    require(result.returncode == 0, 'Failed to publish or verify guest Cargo vendor: '
            + (result.stderr or result.stdout or 'unknown').strip())


def existing_guest_mars_matches(vm, expected_revision, run):
    ver_res = run(lima_shell_prefix(vm, '/') + ['/usr/local/bin/mars', '--version'],
                  capture=True, timeout=15)
    if ver_res.returncode != 0 or not isinstance(ver_res.stdout, str):
        return False
    try:
        _, _, rev, state = version_identity(ver_res.stdout)
    except Refusal:
        return False
    if state != 'clean' or rev != expected_revision:
        return False
    help_res = run(lima_shell_prefix(vm, '/') + ['/usr/local/bin/mars', '--help'],
                   capture=True, timeout=15)
    if help_res.returncode != 0 or not isinstance(help_res.stdout, str):
        return False
    try:
        verify_mars_help_commands(help_res.stdout)
    except Refusal:
        return False
    return True


GUEST_CHECKOUT_CLEANUP_SCRIPT = r"""
import os, re, stat, subprocess, sys

mode, src, checkout, uid_text = sys.argv[1:]
uid = int(uid_text)
pattern = re.compile(r'build-[0-9a-f]{12}-[0-9]+-[0-9a-f]{8}')
current = os.path.basename(checkout)
if (uid != os.geteuid() or not src.startswith('/') or not src.endswith('/mars-src')
        or not pattern.fullmatch(current) or checkout != os.path.join(src, current)):
    sys.exit('invalid_checkout')

flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
src_fd = os.open('/', flags)
for part in src.split('/')[1:]:
    if part in ('', '.', '..'):
        sys.exit('invalid_source_path')
    child = os.open(part, flags, dir_fd=src_fd)
    os.close(src_fd)
    src_fd = child
info = os.fstat(src_fd)
if info.st_uid != uid or info.st_mode & 0o022:
    sys.exit('unsafe_source_directory')

def remove_tree(parent, name):
    fd = os.open(name, flags, dir_fd=parent)
    try:
        opened = os.fstat(fd)
        if opened.st_uid != uid or opened.st_dev != info.st_dev:
            sys.exit('unsafe_checkout_directory')
        for entry in os.listdir(fd):
            item = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(item.st_mode):
                remove_tree(fd, entry)
            else:
                if item.st_uid != uid:
                    sys.exit('unsafe_checkout_entry')
                os.unlink(entry, dir_fd=fd)
        if not os.path.samestat(opened, os.stat(name, dir_fd=parent, follow_symlinks=False)):
            sys.exit('checkout_directory_changed')
        os.rmdir(name, dir_fd=parent)
    finally:
        os.close(fd)

if mode == 'mars-checkout-cleanup':
    remove_tree(src_fd, current)
elif mode == 'mars-stale-build-prune':
    candidates = set(os.listdir(src_fd)) - {current}
    runtime = '/run/user/' + uid_text
    units = subprocess.run(
        ['/usr/bin/systemctl', '--user', 'list-units', 'mars-macos-build-*',
         '--all', '--no-legend', '--no-pager', '--plain'],
        env=dict(os.environ, XDG_RUNTIME_DIR=runtime,
                 DBUS_SESSION_BUS_ADDRESS='unix:path=' + runtime + '/bus'),
        capture_output=True, text=True, timeout=30)
    if units.returncode:
        print('unit_query_failed', file=sys.stderr)
        sys.exit(3)
    for line in units.stdout.splitlines():
        if not line.strip():
            continue
        unit = line.split()[0]
        name = unit.removeprefix('mars-macos-').removesuffix('.scope')
        if not pattern.fullmatch(name) or unit != 'mars-macos-' + name + '.scope':
            print('unattributable_build_unit', file=sys.stderr)
            sys.exit(0)
        candidates.discard(name)
    for name in candidates:
        if not pattern.fullmatch(name):
            continue
        item = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
        if stat.S_ISDIR(item.st_mode) and item.st_uid == uid:
            remove_tree(src_fd, name)
            print(os.path.join(src, name))
else:
    sys.exit('invalid_cleanup_mode')
"""


def build_and_install_guest_mars(vm, mars_source, expected_revision, channel,
                                 guest_home, guest_uid, mars_src, run):
    """Stream named-ref HEAD bundle, verify clean exact checkout, build via rustup run, install."""
    bundle_res = run(['git', '-C', mars_source, 'bundle', 'create', '-', 'HEAD'],
                     capture=True, timeout=BUNDLE_TRANSFER_TIMEOUT_SECONDS, input_bytes=b'')
    require(bundle_res.returncode == 0 and isinstance(bundle_res.stdout, (bytes, bytearray))
            and len(bundle_res.stdout) > 0,
            'Failed to create named-ref HEAD git bundle from --mars-source')
    bundle_bytes = bytes(bundle_res.stdout)

    nonce = f'{expected_revision[:12]}-{os.getpid()}-{secrets.token_hex(4)}'
    bundle_path = f'{mars_src}/.mars-transfer-{nonce}.bundle'
    write_bundle_res = run(
        lima_shell_prefix(vm, '/') +
        ['/bin/sh', '-c', 'set -eu; umask 077; cat > "$1"', 'mars-bundle-write', bundle_path],
        capture=True, timeout=BUNDLE_TRANSFER_TIMEOUT_SECONDS, input_bytes=bundle_bytes)
    require(write_bundle_res.returncode == 0, 'Failed to stream git bundle into guest')

    bundle_staged = True
    try:
        heads_out = probe_output(
            run, lima_shell_prefix(vm, '/') + ['/usr/bin/git', 'bundle', 'list-heads', bundle_path])
        bundled_head = None
        for line in heads_out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == 'HEAD':
                bundled_head = parts[0]
                break
        require(bundled_head == expected_revision,
                f'Bundled HEAD {bundled_head!r} does not match expected_revision {expected_revision!r}')

        checkout_dir = f'{mars_src}/build-{nonce}'
        unbundle_script = (
            'set -eu; '
            'umask 077; '
            'if [ -e "$2" ] || [ -L "$2" ]; then printf "existing_checkout_refused\\n" >&2; exit 1; fi; '
            '/usr/bin/git clone --quiet "$1" "$2"; '
            'rm -f -- "$1"; '
            '/usr/bin/git -C "$2" checkout --quiet --detach "$3"'
        )
        unbundle_res = run(
            lima_shell_prefix(vm, '/') +
            ['/bin/sh', '-c', unbundle_script, 'mars-unbundle',
             bundle_path, checkout_dir, expected_revision],
            capture=True, timeout=BUNDLE_TRANSFER_TIMEOUT_SECONDS)
        require(unbundle_res.returncode == 0,
                'Failed to unbundle and checkout expected_revision in guest')
        bundle_staged = False
    finally:
        if bundle_staged:
            try:
                run(lima_shell_prefix(vm, '/') + ['/bin/rm', '-f', '--', bundle_path],
                    capture=True, timeout=30)
            except BaseException:
                pass

    guest_head = probe_output(
        run, lima_shell_prefix(vm, checkout_dir) + ['/usr/bin/git', '-C', checkout_dir, 'rev-parse', 'HEAD']).strip()
    require(guest_head == expected_revision,
            f'Guest checkout HEAD {guest_head!r} does not match expected_revision {expected_revision!r}')

    guest_status = probe_output(
        run, lima_shell_prefix(vm, checkout_dir) +
        ['/usr/bin/git', '-C', checkout_dir, 'status', '--porcelain', '--untracked-files=all'])
    require(guest_status.strip() == '',
            'Guest checkout is not clean before build; refusing compilation')

    rustup_bin, rustup_units = ensure_guest_rustup_and_toolchain(
        vm, guest_home, guest_uid, channel, run)

    # The transient build unit shares the checkout nonce so a later run can
    # attribute guest build-<nonce> directories to a still-active build unit.
    build_unit = f'mars-macos-build-{nonce}.scope'

    def cleanup(mode, timeout):
        return run(lima_shell_prefix(vm, '/') +
                   ['/usr/bin/python3', '-I', '-c', GUEST_CHECKOUT_CLEANUP_SCRIPT,
                    mode, mars_src, checkout_dir, str(guest_uid)],
                   capture=True, timeout=timeout)

    try:
        cleanup('mars-stale-build-prune', 300)
    except Exception:
        pass

    # Bound compiler memory in the default-sized guest. The release profile
    # still strips debug info and disables development assertions.
    build_script = (
        'set -eu; '
        'export XDG_RUNTIME_DIR="/run/user/$1"; '
        'export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"; '
        'exec /usr/bin/systemd-run --user --scope --collect --expand-environment=no --unit="$2" '
        '--quiet -p Delegate=yes --working-directory="$3" -- '
        '/usr/bin/env -u MARS_SOURCE_STATE -u MARS_SOURCE_REVISION -u MARS_CLI_TREE_SHA256 '
        'CARGO_INCREMENTAL=0 '
        'CARGO_PROFILE_RELEASE_OPT_LEVEL=1 '
        '"$4" run "$5" cargo build --locked --release --bin mars --jobs 1'
    )
    stop_unit_script = (
        'export XDG_RUNTIME_DIR="/run/user/$1"; '
        'export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"; '
        'exec /usr/bin/systemctl --user stop -- "$2"'
    )
    build_finished = False
    try:
        build_res = run(
            lima_shell_prefix(vm, checkout_dir) +
            ['/bin/sh', '-c', build_script, 'mars-macos-build',
             str(guest_uid), build_unit, checkout_dir, rustup_bin, channel],
            capture=True, timeout=3600)
        require(build_res.returncode == 0,
                'Guest cargo build failed: ' + (build_res.stderr or '').strip())
        build_finished = True

        staged_bin = f'/usr/local/bin/.mars.tmp.{nonce}'
        staged_needs_cleanup = True
        try:
            install_res = run(
                lima_shell_prefix(vm, checkout_dir) +
                ['sudo', '-n', '/usr/bin/install', '-o', 'root', '-g', 'root', '-m', '0755',
                 f'{checkout_dir}/target/release/mars', staged_bin],
                capture=True, timeout=30)
            require(install_res.returncode == 0,
                    f'Failed to stage {staged_bin} for /usr/local/bin/mars')

            mv_res = run(
                lima_shell_prefix(vm, checkout_dir) +
                ['sudo', '-n', '/usr/bin/mv', '-f', '--', staged_bin, '/usr/local/bin/mars'],
                capture=True, timeout=30)
            require(mv_res.returncode == 0,
                    'Failed to atomically install /usr/local/bin/mars')
            staged_needs_cleanup = False
        finally:
            if staged_needs_cleanup:
                try:
                    run(lima_shell_prefix(vm, '/') +
                        ['sudo', '-n', '/bin/rm', '-f', '--', staged_bin],
                        capture=True, timeout=30)
                except BaseException:
                    pass

        ver_out = probe_output(
            run, lima_shell_prefix(vm, '/') + ['/usr/local/bin/mars', '--version'])
        _, _, installed_rev, installed_state = version_identity(ver_out)
        require(installed_state == 'clean' and installed_rev == expected_revision,
                f'Installed guest mars version mismatch: state={installed_state!r}, rev={installed_rev!r}')
        help_out = probe_output(
            run, lima_shell_prefix(vm, '/') + ['/usr/local/bin/mars', '--help'])
        verify_mars_help_commands(help_out)

    except BaseException:
        # A transport failure can leave cargo running. Only a successful stop
        # permits deletion in that case. Preserve the original error throughout.
        try:
            if not build_finished:
                stop = run(lima_shell_prefix(vm, '/') +
                           ['/bin/sh', '-c', stop_unit_script, 'mars-build-unit-stop',
                            str(guest_uid), build_unit],
                           capture=True, timeout=120)
                build_finished = stop.returncode == 0
            if build_finished:
                cleanup('mars-checkout-cleanup', 120)
        except BaseException:
            pass
        raise

    checkout_cleanup_res = cleanup('mars-checkout-cleanup', 120)
    require(checkout_cleanup_res.returncode == 0,
            f'Failed to remove temporary guest build checkout {checkout_dir}: '
            + (checkout_cleanup_res.stderr or '').strip())
    return {
        'rustup_bin': rustup_bin,
        'rustup_units': rustup_units,
        'build_unit': build_unit,
        'checkout_dir': None,
        'installed_revision': installed_rev,
    }


def list_lima_vms(run):
    res = run(['limactl', 'list', '-q'], capture=True, timeout=15)
    require(res.returncode == 0 and isinstance(res.stdout, str),
            'Failed to list Lima VMs via limactl list -q')
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def remaining_user_prerequisites(vm, guest_repo=None):
    quoted_vm = shlex.quote(vm)
    if guest_repo:
        doctor_step = (
            f'Run `limactl shell --workdir / {quoted_vm} -- systemd-run --user --scope --collect '
            f'--expand-environment=no --quiet -p Delegate=yes -- /usr/local/bin/mars doctor '
            f'--repo {shlex.quote(guest_repo)} --json` to verify live host readiness.'
        )
    else:
        doctor_step = (
            f'Verify live host readiness inside VM {quoted_vm} by invoking mars-macos-run.py '
            f'with --vm {quoted_vm}, --repo set to your guest-private repository path, '
            'and --execute -- doctor --repo . --json.'
        )
    return [
        'Install a supported root-owned Codex CLI at /usr/bin/codex (or pin /etc/mars/trusted-codex) inside the Linux guest for automatic model selection.',
        'Sign in to your provider inside the Linux guest with its supported login; never copy macOS credentials into the VM.',
        doctor_step,
        'Live physical-Mac qualification remains pending until a reviewed end-to-end run completes.',
    ]


def main(argv=None, run=None, which=None, lock_manager=None, env=None,
         stdout=None, stderr=None):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    run = command if run is None else run
    which = shutil.which if which is None else which
    lock_manager = acquire_vm_lock if lock_manager is None else lock_manager
    env = os.environ if env is None else env

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--vm', default=None,
                        help=f'Lima VM name (default: {DEFAULT_VM_NAME}, or existing '
                             f'{LEGACY_VM_NAME} if present; also honors MARS_LIMA_VM)')
    parser.add_argument('--cpus', type=int, default=4)
    parser.add_argument('--memory', default=None,
                        help='VM memory ceiling for new VMs (default: 25%% of host RAM clamped to 8..16GiB)')
    parser.add_argument('--disk', default='40GiB')
    parser.add_argument('--image', default='template://ubuntu-lts',
                        help='Lima base template or image location')
    parser.add_argument('--mars-source', default=os.getcwd(),
                        help='Local MARS git checkout to bundle into guest')
    parser.add_argument('--home-dir',
                        help='Host home directory for .vm-record and VM locks (default: $HOME)')
    parser.add_argument('--publish-cargo-vendor', metavar='PATH',
                        help='Publish an absolute local Cargo vendor directory for offline Workers')
    parser.add_argument('--no-build', action='store_true',
                        help='Fail closed instead of building if guest /usr/local/bin/mars is missing or stale')
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--plan', action='store_true')
    modes.add_argument('--check', action='store_true')
    modes.add_argument('--apply', action='store_true')
    args = parser.parse_args(argv)

    try:
        vm = resolve_vm_name(args.vm, env)
        memory = args.memory if args.memory is not None else default_vm_memory_gib()
        yaml_text = generate_lima_yaml(args.cpus, memory, args.disk, args.image)
        home_dir = args.home_dir or env.get('HOME') or os.path.expanduser('~')
        require(clean_text(home_dir), 'Host home directory is invalid')

        cargo_publication = {}
        if args.publish_cargo_vendor is not None:
            require(not args.check, '--publish-cargo-vendor requires --plan or --apply')
            if args.plan:
                validate_cargo_vendor(args.publish_cargo_vendor)
            cargo_publication = {'cargo_publication': {
                'source': args.publish_cargo_vendor, 'destination': '/opt/rust/cargo/vendor',
                'config': '/opt/rust/cargo/config.toml', 'offline': True,
            }}

        if args.plan:
            print(json.dumps({
                'schema': 1,
                'mode': 'plan',
                **cargo_publication,
                'vm': vm,
                'created_by': CREATED_BY,
                'lima_yaml': yaml_text,
                'apt_packages': list(REQUIRED_APT_PACKAGES),
                'rust_publication': ('Publish the pinned sysroot to /opt/rust/toolchains '
                                     'and link its tools in /opt/rust/bin.'),
                'persistent_fstypes': sorted(GUEST_LOCAL_PERSISTENT_FSTYPES),
                'record_path': vm_record_path(home_dir, vm),
                'remaining_prerequisites': remaining_user_prerequisites(vm),
            }, sort_keys=True), file=stdout)
            return 0

        if args.check:
            limactl_path = which('limactl')
            brew_path = which('brew')
            vms = list_lima_vms(run) if limactl_path else []
            vm = resolve_vm_name(args.vm, env, home_dir=home_dir, existing_vms=vms)
            vm_exists = vm in vms
            record_path = vm_record_path(home_dir, vm)
            report = {
                'schema': 1,
                'mode': 'check',
                'vm': vm,
                'limactl': limactl_path,
                'brew': brew_path,
                'vm_exists': vm_exists,
                'record_exists': os.path.lexists(record_path),
                'creating_marker_exists': os.path.lexists(vm_creating_path(home_dir, vm)),
                'active_marker_exists': os.path.lexists(vm_active_path(home_dir, vm)),
                'remaining_prerequisites': remaining_user_prerequisites(vm),
            }
            print(json.dumps(report, sort_keys=True), file=stdout)
            return 0

        # --apply mode
        if is_managed_mode(env):
            raise Refusal(
                'Managed execution mode unconditionally refuses heavy --apply setup without a '
                'qualified external supervisor; use --plan or --check instead')

        if args.publish_cargo_vendor is not None:
            validate_cargo_vendor(args.publish_cargo_vendor)
        require(os.path.isdir(home_dir), 'Host home directory must exist')
        require(which('limactl') is not None,
                'limactl is required on PATH; install Lima (e.g. `brew install lima`) first')

        if args.vm is None and not (env.get('MARS_LIMA_VM') or '').strip():
            vm = resolve_vm_name(
                None, env, home_dir=home_dir, existing_vms=list_lima_vms(run))

        expected_revision, toolchain_channel = resolve_source_revision_and_toolchain(
            args.mars_source, run)

        with lock_manager(home_dir, vm):
            creating_marker = vm_creating_path(home_dir, vm)
            active_marker = vm_active_path(home_dir, vm)
            record_path = vm_record_path(home_dir, vm)
            require(not os.path.lexists(creating_marker),
                    f'Refusing setup: interrupted VM creation marker exists ({creating_marker})')
            require(not os.path.lexists(active_marker),
                    f'Refusing setup: unresolved active provisioning/execution marker exists ({active_marker})')

            existing_vms = list_lima_vms(run)
            created_now = False
            if vm in existing_vms:
                verify_vm_ownership(home_dir, vm, run)
            else:
                require(not os.path.lexists(record_path),
                        f'Refusing VM creation: ownership record path already exists ({record_path})')
                verify_host_lima_config_isolation(env)
                write_exclusive_file(creating_marker, json.dumps({
                    'schema': 1,
                    'vm': vm,
                    'created_by': CREATED_BY,
                    'host_pid': os.getpid(),
                }, sort_keys=True) + '\n')
                with tempfile.NamedTemporaryFile('w', suffix='.yaml', prefix='mars-lima-',
                                                 encoding='utf-8', delete=False) as tf:
                    tf.write(yaml_text)
                    yaml_path = tf.name
                try:
                    start_res = run(
                        ['limactl', 'start', f'--name={vm}', '--mount-none', '--tty=false', yaml_path],
                        capture=True, timeout=900)
                    require(start_res.returncode == 0,
                            'limactl start failed: ' + (start_res.stderr or '').strip())
                finally:
                    try:
                        os.unlink(yaml_path)
                    except OSError:
                        pass
                machine_id = validate_machine_id(
                    probe_output(
                        run, lima_shell_prefix(vm, '/') + ['/bin/cat', '/etc/machine-id']).strip(),
                    'Guest /etc/machine-id',
                )
                list_out = probe_output(run, ['limactl', 'list', vm])
                created_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                record_body = (
                    f'created_by={CREATED_BY}\n'
                    f'created_at={created_at}\n'
                    f'provider=lima\n'
                    f'name={vm}\n'
                    f'machine_id={machine_id}\n'
                    f'{list_out}'
                )
                write_exclusive_file(record_path, record_body, mode=0o600)
                os.unlink(creating_marker)
                created_now = True

            # Ordered bootstrap: POSIX pre-bootstrap -> explicit non-root linger -> user session -> two-manager admission
            guest_user, guest_uid, guest_home = run_posix_prebootstrap(vm, run)
            ensure_nonroot_linger_and_user_session(vm, guest_user, guest_uid, run)
            check_two_manager_clearance(vm, run)

            # Success and failure both require fresh two-manager clearance before release.
            with provisioning_marker(active_marker, {
                'schema': 1,
                'vm': vm,
                'phase': 'provisioning',
                'host_pid': os.getpid(),
            }, lambda: check_two_manager_clearance(vm, run)):

                apt_unit = install_guest_apt_packages(vm, run)

                state_root = linux_private_path(f'{guest_home}/mars-state', 'state_root', persistent=True)
                config_dir = linux_private_path(f'{guest_home}/mars-config', 'config_dir', persistent=True)
                mars_src = linux_private_path(f'{guest_home}/mars-src', 'mars_src', persistent=True)
                runtime_root = f'/run/user/{guest_uid}/mars-runtime'
                config_path = f'{config_dir}/machine-global.json'
                identity_path = f'{config_dir}/machine-global-runtime-identity.json'

                dir_entries = verify_and_create_persistent_dirs(
                    vm, state_root, config_dir, mars_src, runtime_root, run)
                check_two_manager_clearance(vm, run)
                rt_status = verify_or_create_machine_global(
                    vm, config_path, identity_path, state_root, runtime_root, run)
                rt_canonical = rt_status.get('canonical_path')
                if rt_canonical:
                    for entry in dir_entries:
                        check_separation(entry['resolved'], rt_canonical,
                                         f'Resolved {entry["input"]} overlaps resolved runtime root')

                if existing_guest_mars_matches(vm, expected_revision, run):
                    # --no-build still runs rustup toolchain install, which
                    # can fetch the pinned toolchain, clippy, or rustfmt.
                    rustup_bin, _ = ensure_guest_rustup_and_toolchain(
                        vm, guest_home, guest_uid, toolchain_channel, run)
                    mars_install_result = {
                        'status': 'up_to_date',
                        'installed_revision': expected_revision,
                    }
                else:
                    if args.no_build:
                        check_two_manager_clearance(vm, run)
                        raise Refusal(
                            'Guest /usr/local/bin/mars is missing or stale and --no-build was set')
                    mars_install_result = build_and_install_guest_mars(
                        vm, args.mars_source, expected_revision, toolchain_channel,
                        guest_home, guest_uid, mars_src, run)
                    rustup_bin = mars_install_result['rustup_bin']
                    mars_install_result['status'] = 'built_and_installed'

                publish_guest_rust_toolchain(
                    vm, guest_home, guest_uid, rustup_bin, toolchain_channel, run)
                if args.publish_cargo_vendor is not None:
                    publish_guest_cargo_vendor(vm, args.publish_cargo_vendor, guest_uid, run)

            print(json.dumps({
                'schema': 1,
                'mode': 'apply',
                **cargo_publication,
                'vm': vm,
                'created_now': created_now,
                'guest_user': guest_user,
                'guest_uid': guest_uid,
                'apt_unit': apt_unit,
                'expected_revision': expected_revision,
                'toolchain_channel': toolchain_channel,
                'machine_global_config': config_path,
                'machine_global_status': rt_status,
                'mars_install': mars_install_result,
                'remaining_prerequisites': remaining_user_prerequisites(
                    vm, mars_install_result.get('checkout_dir')),
            }, sort_keys=True), file=stdout)
            return 0
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
        print(json.dumps({'schema': 1, 'level': 'error', 'error': str(error)},
                         sort_keys=True), file=stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
