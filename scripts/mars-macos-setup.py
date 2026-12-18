#!/usr/bin/env python3
"""OS-portable macOS Lima Linux VM setup for MARS; Python 3.9+, stdlib only.

Plans perform no host probes or mutations. Check is read-only. Apply creates or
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
import shutil
import stat
import subprocess
import sys
import tempfile

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX hosts running offline tests
    fcntl = None


CREATED_BY = 'mars-macos-setup'
GUEST_LOCAL_PERSISTENT_FSTYPES = frozenset(('ext4', 'xfs', 'btrfs'))
FORBIDDEN_MACOS_SHARE_PREFIXES = ('/Users', '/mnt/mac', '/Volumes')
TRANSIENT_ROOT_SEGMENTS = frozenset(('run', 'tmp', 'dev', 'proc', 'sys'))
VM_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
HEX40_RE = re.compile(r'[0-9a-f]{40}')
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


def command(argv, capture=False, timeout=None, input_bytes=None):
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
        options['stdin'] = subprocess.DEVNULL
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
    recorded_id = fields.get('machine_id', '')
    require(clean_text(recorded_id) and len(recorded_id) >= 16,
            f'VM ownership record has invalid machine_id for {vm!r}')
    live_id = probe_output(run, lima_shell_prefix(vm, '/') + ['/bin/cat', '/etc/machine-id']).strip()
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
    require(len(lines) == 4, 'MARS version requires a four-line structured build identity')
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
    require(package is not None and revision is not None and state is not None,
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
/usr/bin/systemd-run --user --scope --expand-environment=no --quiet -p Delegate=yes -- /bin/true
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

create_mode = sys.argv[1] == '--create'
targets = sys.argv[2:]
results = []
for path in targets:
    resolved_before, fstype_before, target_before = probe_mount(path)
    if create_mode:
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        resolved_after, fstype_after, target_after = probe_mount(path)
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
print(json.dumps(results))
'''

GUEST_RUNTIME_IDENTITY_SCRIPT = r'''
import json
import os
import stat
import sys

config_path, identity_path, state_root, runtime_root = sys.argv[1:5]
state_file = os.path.join(state_root, 'machine-global-state-v1.json')

with open('/proc/sys/kernel/random/boot_id', 'r', encoding='utf-8') as stream:
    boot_id = stream.read().strip()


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


reject_symlink_ancestors(runtime_root)
state_real = os.path.realpath(state_root)

config_exists = os.path.lexists(config_path)
state_exists = os.path.lexists(state_file)
identity_exists = os.path.lexists(identity_path)

if config_exists or state_exists:
    if not config_exists or not stat.S_ISREG(os.lstat(config_path).st_mode):
        sys.stderr.write('existing machine-global state without regular config file\n')
        sys.exit(2)
    if not identity_exists or not stat.S_ISREG(os.lstat(identity_path).st_mode):
        sys.stderr.write('existing machine-global config/state without regular runtime identity sidecar; use a fresh state/config/runtime set\n')
        sys.exit(2)
    with open(config_path, 'r', encoding='utf-8') as stream:
        cfg = json.load(stream)
    max_grace = 31 * 24 * 60 * 60
    if (not isinstance(cfg, dict) or
            set(cfg.keys()) != {'version', 'state_root', 'roots'} or
            type(cfg.get('version')) is not int or cfg.get('version') != 1 or
            cfg.get('state_root') != state_real or
            not isinstance(cfg.get('roots'), list) or
            not (1 <= len(cfg['roots']) <= 128)):
        sys.stderr.write('existing machine-global.json failed schema or state_root validation\n')
        sys.exit(2)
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
        if (not isinstance(rid, str) or not rid or rid in seen_ids or
                not isinstance(rpath, str) or not rpath.startswith('/') or
                type(grace) is not int or not (1 <= grace <= max_grace) or
                not isinstance(protected, list) or len(protected) > 4096):
            sys.stderr.write('existing machine-global.json root entry failed field bounds validation\n')
            sys.exit(2)
        seen_ids.add(rid)
        if rid == 'runtime':
            runtime_entries.append(root)
    if len(runtime_entries) != 1:
        sys.stderr.write('existing machine-global.json missing unique runtime root declaration\n')
        sys.exit(2)
    declared_rt = runtime_entries[0]['path']
    reject_symlink_ancestors(declared_rt)
    with open(identity_path, 'r', encoding='utf-8') as stream:
        recorded = json.load(stream)
    if not os.path.isdir(declared_rt) or os.path.islink(declared_rt):
        sys.stderr.write('declared runtime root is missing or replaced; satisfy Release the runtime and use a fresh config/state/runtime set\n')
        sys.exit(3)
    rt_real = os.path.realpath(declared_rt)
    rt_stat = os.lstat(rt_real)
    if (declared_rt != rt_real or
            not disjoint(rt_real, state_real) or
            recorded.get('canonical_path') != rt_real or
            recorded.get('boot_id') != boot_id or
            recorded.get('device') != rt_stat.st_dev or
            recorded.get('inode') != rt_stat.st_ino):
        sys.stderr.write('declared runtime root identity changed (reboot, config drift, or replacement); satisfy Release the runtime and use a fresh config/state/runtime set\n')
        sys.exit(4)
    print(json.dumps({'status': 'verified_existing', 'boot_id': boot_id, 'canonical_path': rt_real}))
    sys.exit(0)

os.makedirs(runtime_root, mode=0o700, exist_ok=True)
reject_symlink_ancestors(runtime_root)
os.chmod(runtime_root, 0o700)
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
              ['sudo', '-n', '/usr/bin/systemd-run', '--scope', '--expand-environment=no',
               f'--unit={unit}', '--quiet', '--', '/bin/sh', '-c', apt_script],
              capture=True, timeout=600)
    require(res.returncode == 0,
            'Guest apt-get installation failed: ' + (res.stderr or '').strip())
    return unit


def verify_and_create_persistent_dirs(vm, state_root, config_dir, mars_src, runtime_root, run):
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
    check_separation(r_state, r_src, 'Resolved state_root overlaps resolved mars_src')
    check_separation(r_state, runtime_root, 'Resolved state_root overlaps runtime_root')
    check_separation(r_src, runtime_root, 'Resolved mars_src overlaps runtime_root')
    check_separation(r_cfg, r_src, 'Resolved config_dir overlaps resolved mars_src')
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


def ensure_guest_rustup_and_toolchain(vm, guest_home, guest_uid, channel, run):
    rustup_bin = resolve_guest_rustup(vm, guest_home, run)
    rustup_units = []
    if rustup_bin is None:
        unit = make_scope_unit('rustup')
        rustup_units.append(unit)
        bootstrap_outer = (
            'set -eu; '
            'export XDG_RUNTIME_DIR="/run/user/$1"; '
            'export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"; '
            'exec /usr/bin/systemd-run --user --scope --expand-environment=no --unit="$2" '
            '--quiet -p Delegate=yes -- /bin/sh -c "$3" mars-rustup-install "$4"'
        )
        res = run(lima_shell_prefix(vm, '/') +
                  ['/bin/sh', '-c', bootstrap_outer, 'mars-macos-setup',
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
        'exec /usr/bin/systemd-run --user --scope --expand-environment=no --unit="$2" '
        '--quiet -p Delegate=yes -- "$3" toolchain install "$4" --profile minimal'
    )
    res = run(lima_shell_prefix(vm, '/') +
              ['/bin/sh', '-c', tc_script, 'mars-macos-setup',
               str(guest_uid), tc_unit, rustup_bin, channel],
              capture=True, timeout=600)
    require(res.returncode == 0,
            f'Guest rustup toolchain install {channel!r} failed: ' + (res.stderr or '').strip())
    return rustup_bin, rustup_units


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


def build_and_install_guest_mars(vm, mars_source, expected_revision, channel,
                                 guest_home, guest_uid, mars_src, run):
    """Stream named-ref HEAD bundle, verify clean exact checkout, build via rustup run, install."""
    bundle_res = run(['git', '-C', mars_source, 'bundle', 'create', '-', 'HEAD'],
                     capture=True, timeout=120, input_bytes=b'')
    require(bundle_res.returncode == 0 and isinstance(bundle_res.stdout, (bytes, bytearray))
            and len(bundle_res.stdout) > 0,
            'Failed to create named-ref HEAD git bundle from --mars-source')
    bundle_bytes = bytes(bundle_res.stdout)

    nonce = f'{expected_revision[:12]}-{os.getpid()}-{secrets.token_hex(4)}'
    bundle_path = f'{mars_src}/.mars-transfer-{nonce}.bundle'
    write_bundle_res = run(
        lima_shell_prefix(vm, '/') +
        ['/bin/sh', '-c', 'set -eu; umask 077; cat > "$1"', 'mars-bundle-write', bundle_path],
        capture=True, timeout=120, input_bytes=bundle_bytes)
    require(write_bundle_res.returncode == 0, 'Failed to stream git bundle into guest')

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
        capture=True, timeout=120)
    require(unbundle_res.returncode == 0,
            'Failed to unbundle and checkout expected_revision in guest')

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

    build_unit = make_scope_unit('build')
    build_script = (
        'set -eu; '
        'export XDG_RUNTIME_DIR="/run/user/$1"; '
        'export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"; '
        'exec /usr/bin/systemd-run --user --scope --expand-environment=no --unit="$2" '
        '--quiet -p Delegate=yes --working-directory="$3" -- '
        '/usr/bin/env -u MARS_SOURCE_STATE -u MARS_SOURCE_REVISION '
        '"$4" run "$5" cargo build --locked --release --bin mars'
    )
    build_res = run(
        lima_shell_prefix(vm, checkout_dir) +
        ['/bin/sh', '-c', build_script, 'mars-macos-build',
         str(guest_uid), build_unit, checkout_dir, rustup_bin, channel],
        capture=True, timeout=3600)
    require(build_res.returncode == 0,
            'Guest cargo build failed: ' + (build_res.stderr or '').strip())

    install_res = run(
        lima_shell_prefix(vm, checkout_dir) +
        ['sudo', '-n', '/usr/bin/install', '-m', '0755',
         f'{checkout_dir}/target/release/mars', '/usr/local/bin/mars'],
        capture=True, timeout=30)
    require(install_res.returncode == 0, 'Failed to install /usr/local/bin/mars')

    ver_out = probe_output(
        run, lima_shell_prefix(vm, '/') + ['/usr/local/bin/mars', '--version'])
    _, _, installed_rev, installed_state = version_identity(ver_out)
    require(installed_state == 'clean' and installed_rev == expected_revision,
            f'Installed guest mars version mismatch: state={installed_state!r}, rev={installed_rev!r}')
    help_out = probe_output(
        run, lima_shell_prefix(vm, '/') + ['/usr/local/bin/mars', '--help'])
    verify_mars_help_commands(help_out)
    return {
        'rustup_bin': rustup_bin,
        'rustup_units': rustup_units,
        'build_unit': build_unit,
        'checkout_dir': checkout_dir,
        'installed_revision': installed_rev,
    }


def list_lima_vms(run):
    res = run(['limactl', 'list', '-q'], capture=True, timeout=15)
    require(res.returncode == 0 and isinstance(res.stdout, str),
            'Failed to list Lima VMs via limactl list -q')
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def remaining_user_prerequisites(vm, guest_repo='<guest-repo-path>'):
    return [
        'Install a supported root-owned Codex CLI at /usr/bin/codex (or pin /etc/mars/trusted-codex) inside the Linux guest for automatic model selection.',
        'Sign in to your provider inside the Linux guest with its supported login; never copy macOS credentials into the VM.',
        f'Run `limactl shell --workdir / {vm} -- systemd-run --user --scope --expand-environment=no --quiet -p Delegate=yes -- /usr/local/bin/mars doctor --repo {guest_repo} --json` to verify live host readiness.',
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
    parser.add_argument('--vm', default='mars-linux',
                        help='Lima VM name (default: mars-linux)')
    parser.add_argument('--cpus', type=int, default=4)
    parser.add_argument('--memory', default='8GiB')
    parser.add_argument('--disk', default='40GiB')
    parser.add_argument('--image', default='template://ubuntu-lts',
                        help='Lima base template or image location')
    parser.add_argument('--mars-source', default=os.getcwd(),
                        help='Local MARS git checkout to bundle into guest')
    parser.add_argument('--home-dir',
                        help='Host home directory for .vm-record and VM locks (default: $HOME)')
    parser.add_argument('--no-build', action='store_true',
                        help='Fail closed instead of building if guest /usr/local/bin/mars is missing or stale')
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--plan', action='store_true')
    modes.add_argument('--check', action='store_true')
    modes.add_argument('--apply', action='store_true')
    args = parser.parse_args(argv)

    try:
        vm = validate_vm_name(args.vm)
        yaml_text = generate_lima_yaml(args.cpus, args.memory, args.disk, args.image)
        home_dir = args.home_dir or env.get('HOME') or os.path.expanduser('~')
        require(clean_text(home_dir), 'Host home directory is invalid')

        if args.plan:
            print(json.dumps({
                'schema': 1,
                'mode': 'plan',
                'vm': vm,
                'created_by': CREATED_BY,
                'lima_yaml': yaml_text,
                'apt_packages': list(REQUIRED_APT_PACKAGES),
                'persistent_fstypes': sorted(GUEST_LOCAL_PERSISTENT_FSTYPES),
                'record_path': vm_record_path(home_dir, vm),
                'remaining_prerequisites': remaining_user_prerequisites(vm),
            }, sort_keys=True), file=stdout)
            return 0

        if args.check:
            limactl_path = which('limactl')
            brew_path = which('brew')
            vms = list_lima_vms(run) if limactl_path else []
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

        require(os.path.isdir(home_dir), 'Host home directory must exist')
        require(which('limactl') is not None,
                'limactl is required on PATH; install Lima (e.g. `brew install lima`) first')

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
                machine_id = probe_output(
                    run, lima_shell_prefix(vm, '/') + ['/bin/cat', '/etc/machine-id']).strip()
                require(clean_text(machine_id) and len(machine_id) >= 16,
                        'Guest /etc/machine-id is missing or invalid')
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

            # Retain .active across ALL heavy provisioning steps until final two-manager clearance
            write_exclusive_file(active_marker, json.dumps({
                'schema': 1,
                'vm': vm,
                'phase': 'provisioning',
                'host_pid': os.getpid(),
            }, sort_keys=True) + '\n')

            apt_unit = install_guest_apt_packages(vm, run)

            state_root = linux_private_path(f'{guest_home}/mars-state', 'state_root', persistent=True)
            config_dir = linux_private_path(f'{guest_home}/mars-config', 'config_dir', persistent=True)
            mars_src = linux_private_path(f'{guest_home}/mars-src', 'mars_src', persistent=True)
            runtime_root = f'/run/user/{guest_uid}/mars-runtime'
            config_path = f'{config_dir}/machine-global.json'
            identity_path = f'{config_dir}/machine-global-runtime-identity.json'

            dir_entries = verify_and_create_persistent_dirs(
                vm, state_root, config_dir, mars_src, runtime_root, run)
            rt_status = verify_or_create_machine_global(
                vm, config_path, identity_path, state_root, runtime_root, run)
            rt_canonical = rt_status.get('canonical_path')
            if rt_canonical:
                for entry in dir_entries:
                    check_separation(entry['resolved'], rt_canonical,
                                     f'Resolved {entry["input"]} overlaps resolved runtime root')

            if existing_guest_mars_matches(vm, expected_revision, run):
                mars_install_result = {
                    'status': 'up_to_date',
                    'installed_revision': expected_revision,
                }
            else:
                require(not args.no_build,
                        'Guest /usr/local/bin/mars is missing or stale and --no-build was set')
                mars_install_result = build_and_install_guest_mars(
                    vm, args.mars_source, expected_revision, toolchain_channel,
                    guest_home, guest_uid, mars_src, run)
                mars_install_result['status'] = 'built_and_installed'

            # Final symmetric two-manager clearance BEFORE removing .active
            check_two_manager_clearance(vm, run)
            os.unlink(active_marker)

            print(json.dumps({
                'schema': 1,
                'mode': 'apply',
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
                    vm, mars_install_result.get('checkout_dir', '<guest-repo-path>')),
            }, sort_keys=True), file=stdout)
            return 0
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
        print(json.dumps({'schema': 1, 'level': 'error', 'error': str(error)},
                         sort_keys=True), file=stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
