#!/usr/bin/env python3
"""Plan or launch MARS through an isolated Lima Linux VM on macOS; Python 3.9+, stdlib only.

Plans perform no host probes. Execution, guest probes, and locking are injectable
so offline callers and tests never need macOS, Lima, or MARS.
"""

import argparse
from contextlib import contextmanager
import json
import os
import re
import secrets
import subprocess
import sys

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX hosts running offline tests
    fcntl = None


FLAT_COMMANDS = frozenset(('run', 'plan', 'status', 'collect', 'resume', 'feedback',
                           're-audit', 'artifacts'))

EXPLICIT_COMMANDS = FLAT_COMMANDS | frozenset((
    'agent', 'agents', 'autopilot', 'consult', 'coord', 'doctor',
    'eval-harness', 'evaluation', 'help', 'inbox', 'init', 'issue', 'live', 'llm',
    'machine-global', 'merge', 'optimizer', 'orchestrate', 'peer', 'pr',
    'refresh-codex-models', 'repo', 'review', 'scope', 'state', 'steer',
    'supervise', 'sync', 'worktree', '--help', '--version',
))

GUEST_LOCAL_PERSISTENT_FSTYPES = frozenset(('ext4', 'xfs', 'btrfs'))
DEFAULT_VM_NAME = 'mars-runtime'
LEGACY_VM_NAME = 'mars-linux'
FORBIDDEN_MACOS_SHARE_PREFIXES = ('/Users', '/mnt/mac', '/Volumes')
FORBIDDEN_SHARE_FSTYPES = frozenset(('virtiofs', '9p', 'fuse.sshfs', 'vboxsf', 'cifs', 'nfs', 'nfs4'))
TRANSIENT_ROOT_SEGMENTS = frozenset(('run', 'tmp', 'dev', 'proc', 'sys'))
RUN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
VM_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
UNIT_PATTERNS = ('mars-macos-*', 'mars-process-*')
SYSTEMCTL_LIST_FLAGS = ('--all', '--no-legend', '--no-pager', '--plain')
GUEST_RUST_BIN = '/opt/rust/bin'
WORKER_PATH_APPEND = 'MARS_WORKER_PATH_APPEND'
WORKER_READ_ONLY_ROOTS = 'MARS_WORKER_READ_ONLY_ROOTS'
WORKER_CARGO_HOME = 'MARS_WORKER_CARGO_HOME'
WORKER_MEMORY_MAX_BYTES = 'MARS_WORKER_MEMORY_MAX_BYTES'
WORKER_MEMORY_MAX_BYTES_MIN = 16 * 1024 * 1024
WORKER_MEMORY_MAX_BYTES_MAX = 16 * 1024 * 1024 * 1024
WORKER_TASKS_MAX = 'MARS_WORKER_TASKS_MAX'
WORKER_TASKS_MAX_MIN = 1
WORKER_TASKS_MAX_MAX = 4096


class Refusal(ValueError):
    """An unsafe input or an unverified launch prerequisite."""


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


def list_lima_vms(run):
    try:
        res = run(['limactl', 'list', '-q'], capture=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0 or not isinstance(res.stdout, str):
        return None
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def resolve_vm_name(explicit_vm, env=None, lock_dir=None, run=None):
    """Resolve the target Lima VM name with backwards-compatible mars-linux fallback.

    Precedence:
    1. Explicit --vm flag (never falls back).
    2. Explicit non-empty MARS_LIMA_VM environment variable (never falls back).
    3. Default 'mars-runtime', falling back to an existing 'mars-linux' VM when
       'mars-runtime' has no ownership record/markers in lock_dir, is absent
       from `limactl list -q` (when verified via run), and
       'mars-linux.vm-record' is present.
    """
    if explicit_vm is not None:
        return validate_vm_name(explicit_vm)
    source = os.environ if env is None else env
    env_vm = source.get('MARS_LIMA_VM')
    if env_vm is not None and env_vm.strip():
        return validate_vm_name(env_vm)
    if lock_dir is not None:
        default_present = any(
            os.path.lexists(path) for path in (
                vm_record_path(lock_dir, DEFAULT_VM_NAME),
                vm_creating_path(lock_dir, DEFAULT_VM_NAME),
                vm_active_path(lock_dir, DEFAULT_VM_NAME),
            )
        )
        legacy_present = os.path.lexists(vm_record_path(lock_dir, LEGACY_VM_NAME))
        if not default_present and legacy_present:
            if run is not None:
                vms = list_lima_vms(run)
                if vms is None or DEFAULT_VM_NAME in vms:
                    return DEFAULT_VM_NAME
            return LEGACY_VM_NAME
    return DEFAULT_VM_NAME


def is_macos_share_path(path):
    for prefix in FORBIDDEN_MACOS_SHARE_PREFIXES:
        if path == prefix or path.startswith(prefix + '/'):
            return True
    return False


def linux_private_path(value, label, persistent=False):
    """Validate an absolute guest-private Linux path lexically."""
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


def executable(value, default='mars'):
    if value is None:
        return default
    require(clean_text(value) and value.startswith('/') and '\\' not in value,
            'Executable override must use an absolute path')
    parts = value.split('/')[1:]
    require(bool(parts) and all(part and part not in ('.', '..') for part in parts),
            'Executable override has traversal or empty components')
    return '/' + '/'.join(parts)


def check_separation(left, right, message):
    if left is not None and right is not None:
        left_norm = left.rstrip('/') or '/'
        right_norm = right.rstrip('/') or '/'
        require(not (left_norm == right_norm or
                     left_norm.startswith(right_norm.rstrip('/') + '/') or
                     right_norm.startswith(left_norm.rstrip('/') + '/')), message)


def command(argv, capture=False, timeout=None, input_data=None):
    """Shell-free host runner with close_fds=True."""
    options = {
        'close_fds': True,
        'check': False,
        'text': True,
        'encoding': 'utf-8',
        'timeout': timeout,
    }
    if input_data is not None:
        options['input'] = input_data
    else:
        options['stdin'] = subprocess.DEVNULL
    if capture:
        options.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return subprocess.run(argv, **options)


def probe_output(run, argv, timeout=15):
    result = run(argv, capture=True, timeout=timeout)
    require(result.returncode == 0, 'Probe failed: ' + json.dumps(argv))
    require(isinstance(result.stdout, str), 'Probe returned no text')
    return result.stdout


def lima_shell_prefix(vm, workdir):
    return ['limactl', 'shell', '--workdir', workdir, vm, '--']


def make_scope_unit(role='run'):
    return f'mars-macos-{role}-{os.getpid()}-{secrets.token_hex(4)}.scope'


def is_managed_mode(env=None):
    source = os.environ if env is None else env
    return (source.get('MARS_MANAGED_EXECUTION') == '1' or
            source.get('MARS_REQUIRE_ADMISSION_GATE') == '1')


def is_plan_command(arguments):
    return (arguments[:1] == ['plan'] or
            arguments[:2] in (['run', '--dry-run'], ['supervise', 'plan']) or
            (len(arguments) >= 3 and arguments[0] == 'run' and
             not arguments[1].startswith('-') and arguments[2] == '--dry-run'))


SUBCOMMAND_PARENTS = frozenset((
    'agent', 'agents', 'artifacts', 'autopilot', 'consult', 'eval-harness',
    'evaluation', 'inbox', 'llm', 'machine-global', 'merge', 'optimizer',
    'orchestrate', 'repo', 'review', 'scope', 'steer', 'supervise', 'sync',
    'worktree',
))


NESTED_SUBCOMMAND_PARENTS = frozenset((
    ('machine-global', 'retention'),
    ('inbox', 'workspace'),
))


def is_strict_help_invocation(arguments):
    """Recognize exact subcommand help requests without misclassifying positional `help` on leaf commands."""
    if not arguments:
        return False
    if len(arguments) >= 2 and arguments[-1] in ('--help', '-h') and len(arguments) <= 4:
        if all(not tok.startswith('-') for tok in arguments[:-1]):
            return True
    if not all(not tok.startswith('-') for tok in arguments):
        return False
    if len(arguments) >= 2 and arguments[0] in SUBCOMMAND_PARENTS and arguments[1] == 'help':
        return True
    if (len(arguments) >= 3 and (arguments[0], arguments[1]) in NESTED_SUBCOMMAND_PARENTS
            and arguments[2] == 'help'):
        return True
    return False


def is_run_command(arguments):
    """Commands that spawn supervised/external workloads and require a delegated scope."""
    if is_strict_help_invocation(arguments) or is_plan_command(arguments):
        return False
    if arguments[:3] in (['inbox', 'workspace', 'run'], ['inbox', 'workspace', 'watch']):
        return True
    if arguments[:2] in (['supervise', 'run'], ['supervise', 're-audit'],
                         ['supervise', 'resume'], ['inbox', 'run'], ['inbox', 'watch']):
        return True
    if arguments[:2] == ['autopilot', 'status']:
        return False
    return arguments[:1] in (['run'], ['resume'], ['re-audit'], ['autopilot'], ['orchestrate'], ['agent'])


def requires_machine_global_flags(arguments):
    """Execution commands that accept and require explicit machine-global runtime verification."""
    if is_strict_help_invocation(arguments) or is_plan_command(arguments):
        return False
    if arguments[:2] in (['supervise', 'run'], ['supervise', 're-audit']):
        return True
    return arguments[:1] in (['run'], ['re-audit'])


def _parse_repo_json_help(args, repo):
    """Validate strictly --repo <repo>, --json, --help with no extra tokens or duplicates."""
    seen_repo = False
    seen_json = False
    seen_help = False
    index = 0
    while index < len(args):
        token = args[index]
        if token == '--json':
            if seen_json:
                return False
            seen_json = True
            index += 1
        elif token == '--help':
            if seen_help:
                return False
            seen_help = True
            index += 1
        elif token == '--repo':
            if seen_repo or index + 1 >= len(args):
                return False
            val = args[index + 1]
            if val not in ('.', repo):
                return False
            seen_repo = True
            index += 2
        elif token.startswith('--repo='):
            if seen_repo:
                return False
            val = token.partition('=')[2]
            if val not in ('.', repo):
                return False
            seen_repo = True
            index += 1
        else:
            return False
    return True


def is_managed_low_load_command(arguments, repo):
    """Strict option-validated allowlist of verified low-load read-only commands."""
    if not arguments:
        return False
    if arguments in (['--version'], ['--help']):
        return True
    if arguments[0] == 'doctor':
        return _parse_repo_json_help(arguments[1:], repo)
    if arguments[0] == 'status':
        rest = arguments[1:]
        if rest == ['--help']:
            return True
        positionals = []
        flag_tokens = []
        index = 0
        while index < len(rest):
            token = rest[index]
            if token in ('--json', '--help') or token.startswith('--repo='):
                flag_tokens.append(token)
                index += 1
            elif token == '--repo':
                if index + 1 >= len(rest):
                    return False
                flag_tokens.extend((token, rest[index + 1]))
                index += 2
            elif token.startswith('-'):
                return False
            else:
                positionals.append(token)
                index += 1
        if len(positionals) != 1 or not RUN_ID_RE.fullmatch(positionals[0]):
            return False
        return _parse_repo_json_help(flag_tokens, repo)
    if arguments[:2] == ['machine-global', 'status']:
        # Only --help is purely stateless; live `machine-global status` acquires a state lock file.
        return arguments[2:] == ['--help']
    if arguments[:2] == ['worktree', 'list']:
        return _parse_repo_json_help(arguments[2:], repo)
    if arguments[:2] == ['sync', 'status']:
        return _parse_repo_json_help(arguments[2:], repo)
    return False


def diagnostic_command(arguments, repo):
    if arguments in (['--version'], ['--help']):
        return True
    if arguments and arguments[0] == 'doctor':
        return _parse_repo_json_help(arguments[1:], repo)
    return False


GUEST_HOME_PROBE = 'import os, pwd; print(pwd.getpwuid(os.geteuid()).pw_dir)'


def with_guest_config(arguments, home):
    home = linux_private_path(home, 'Guest home', persistent=True)
    # Insert immediately after the command, before any forwarded end-of-options marker.
    start = 2 if arguments[0] == 'supervise' else 1
    flags = ['--machine-global-config', home + '/mars-config/machine-global.json',
             '--machine-global-runtime-root-id', 'runtime']
    return arguments[:start] + flags + arguments[start:]


def check_arguments(arguments, repo, state_dir):
    require(bool(arguments) and arguments[0] in EXPLICIT_COMMANDS,
            'Pass an explicit MARS command after --. For a goal, use mars run --from-goal FILE')
    require(all(clean_text(value, empty=True) for value in arguments),
            'Forwarded arguments contain controls or are too long')
    authority = {}
    worktree_option = '--worktree-root'
    options = ('--repo', '--machine-global-config', '--machine-global-runtime-root-id',
               worktree_option)
    mg_subcommand = arguments[:1] == ['machine-global']
    if mg_subcommand:
        options = options + ('--config', '--root-id')
    plan = is_plan_command(arguments)
    index = 0
    while index < len(arguments):
        value = arguments[index]
        if value == '--':
            break
        if value == '--literal-goal':
            require(index + 1 < len(arguments), 'Missing value for forwarded --literal-goal')
            index += 2
            continue
        name, equals, operand = value.partition('=')
        require(name != '--state-dir',
                'Pass --state-dir once before the wrapper -- separator')
        if name in options:
            require(name not in authority, 'Duplicate forwarded ' + name + ' refused')
            if not equals:
                index += 1
                require(index < len(arguments) and not arguments[index].startswith('--'),
                        'Missing value for forwarded ' + name)
                operand = arguments[index]
            require(bool(operand), 'Missing value for forwarded ' + name)
            authority[name] = operand
            if name == '--repo':
                require(operand in ('.', repo),
                        'Forwarded --repo must be . or the declared Linux repository')
            elif name in ('--machine-global-config', '--config', worktree_option):
                linux_private_path(operand, 'Forwarded ' + name, persistent=True)
            else:
                require(bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', operand))
                        and operand not in ('.', '..'),
                        f'Forwarded {name} is invalid')
        index += 1
    has_config = '--machine-global-config' in authority
    has_runtime_root_id = '--machine-global-runtime-root-id' in authority
    worktree_retention = arguments[:2] in (['worktree', 'gc'], ['worktree', 'lifecycle'])
    if plan or worktree_retention:
        require(not has_runtime_root_id or has_config,
                'Forward --machine-global-config when using --machine-global-runtime-root-id')
    elif requires_machine_global_flags(arguments):
        require(has_config and has_runtime_root_id,
                'Executable MARS runs require explicit --machine-global-config and '
                '--machine-global-runtime-root-id so runtime identity can be verified')
    else:
        require(has_config == has_runtime_root_id,
                'Forward --machine-global-config and --machine-global-runtime-root-id together')
    if mg_subcommand and not is_strict_help_invocation(arguments):
        require('--config' in authority,
                'machine-global subcommands require explicit --config')
        if arguments[:2] == ['machine-global', 'claim']:
            require('--root-id' in authority,
                    'machine-global claim requires explicit --root-id')
    worktree = authority.get(worktree_option)
    check_separation(state_dir, repo, '--state-dir must be separate from the repository')
    check_separation(worktree, repo, '--worktree-root must be separate from the repository')
    check_separation(worktree, state_dir, '--worktree-root must be separate from --state-dir')
    return authority


GUEST_ISOLATION_PROBE = '''set -eu
if [ -n "${SSH_AUTH_SOCK:-}" ]; then
    printf '%s\\n' 'ssh_agent_forwarded'
    exit 1
fi
while IFS=' ' read -r _src target fstype _rest; do
    case "$target" in
        /Users|/Users/*|/mnt/mac|/mnt/mac/*|/Volumes|/Volumes/*)
            printf 'forbidden_mount_target:%s\\n' "$target"
            exit 1
            ;;
    esac
    case "$fstype" in
        virtiofs|9p|fuse.sshfs|vboxsf|cifs|nfs|nfs4)
            printf 'forbidden_mount_fstype:%s:%s\\n' "$fstype" "$target"
            exit 1
            ;;
    esac
done < /proc/mounts
printf 'ok\\n'
'''

GUEST_PATH_MOUNT_PROBE = r'''
import json
import os
import subprocess
import sys

def resolve_with_ancestor(path):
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
    probe_target = real_base
    out = subprocess.run(
        ['/usr/bin/findmnt', '-n', '-o', 'FSTYPE,TARGET', '-T', probe_target],
        capture_output=True, text=True, check=False, timeout=10,
    )
    if out.returncode != 0 or not out.stdout.strip():
        sys.exit(2)
    parts = out.stdout.strip().splitlines()[0].split(None, 1)
    if len(parts) != 2:
        sys.exit(3)
    return {'input': path, 'resolved': resolved, 'fstype': parts[0], 'target': parts[1]}

results = [resolve_with_ancestor(arg) for arg in sys.argv[1:]]
print(json.dumps(results))
'''

GUEST_MARS_LOOKUP = r'''
from glob import glob
import os
import re
import stat
import sys


def trusted_file(path, owners):
    try:
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o6022
                or info.st_uid not in owners or not os.access(path, os.X_OK)):
            return False
        while path != '/':
            path = os.path.dirname(path)
            info = os.lstat(path)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners:
                return False
            sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if info.st_mode & 0o022 and not sticky:
                return False
    except OSError:
        return False
    return True


def find_mars(repo, home, uid):
    repo = os.path.realpath(repo)
    if not os.path.isdir(repo):
        return None
    directory = repo
    while True:
        marker = os.path.join(directory, '.git')
        if os.path.isdir(marker) or os.path.isfile(marker):
            repo = directory
            break
        parent = os.path.dirname(directory)
        if parent == directory:
            break
        directory = parent
    home = os.path.realpath(home)
    user_installs = [os.path.join(home, suffix) for suffix in ('.local/bin/mars', '.cargo/bin/mars')]
    system_installs = ['/usr/local/bin/mars', '/usr/bin/mars', '/bin/mars']
    profiles = [os.path.join(home, suffix) for suffix in (
        '.nix-profile/bin/mars', '.local/state/nix/profiles/profile/bin/mars')]
    default_profile = '/nix/var/nix/profiles/default/bin/mars'
    store = sorted(glob('/nix/store/*-mars-*/bin/mars'), reverse=True)
    for candidate in user_installs + profiles + system_installs + [default_profile] + store:
        physical = os.path.realpath(candidate)
        if os.path.commonpath((repo, physical)) == repo:
            continue
        if physical in system_installs:
            owners = {0}
        elif (physical in user_installs or re.fullmatch(
                r'/nix/store/[0-9a-z]{32}-mars-[A-Za-z0-9+._?=-]+/bin/mars', physical)):
            owners = {0, uid}
        else:
            continue
        if trusted_file(physical, owners):
            return physical
    return None


if __name__ == '__main__':
    import pwd

    uid = os.getuid()
    selected = find_mars(sys.argv[1], pwd.getpwuid(uid).pw_dir, uid)
    if selected is None:
        sys.exit(1)
    print(selected)
'''

GUEST_WORKER_RUST_PROBE = r'''
import json
import os
from pathlib import Path
import stat
import sys

def published_directory(directory, label):
    try:
        directory.lstat()
    except FileNotFoundError:
        return False
    # Refuse aliases and writable ancestors as well as unsafe publications.
    for path in (directory, *directory.parents):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            sys.exit(f'unsafe guest {label} directory: {path}')
    return True


rust_bin = Path(sys.argv[1])
rust_present = published_directory(rust_bin, 'Rust tool')
cargo = rust_bin.parent / 'cargo'
cargo_present = published_directory(cargo, 'Cargo home')
if cargo_present:
    config = cargo / 'config.toml'
    try:
        info = config.lstat()
    except FileNotFoundError:
        sys.exit(f'missing guest Cargo config: {config}')
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        sys.exit(f'unsafe guest Cargo config: {config}')
    for name in ('credentials', 'credentials.toml', '.credentials', '.credentials.toml'):
        try:
            (cargo / name).lstat()
        except FileNotFoundError:
            continue
        sys.exit(f'unsafe guest Cargo credential entry: {name}')

print(json.dumps([rust_present, *(os.environ.get(key, '') for key in sys.argv[2:4]),
                  os.environ.get(sys.argv[4], str(cargo) if cargo_present else '')]))
'''

SCOPE_SCRIPT = '''set -eu
umask 077
uid=$(/usr/bin/id -u)
if [ "$uid" -eq 0 ]; then
    printf '%s\\n' 'mars run requires an ordinary non-root Linux user' >&2
    exit 1
fi
unset MARS_CAM_AUTHORITY_SOCKET CODEX_HOME MARS_SUPERVISE_WORKTREE_ROOT
export XDG_RUNTIME_DIR="/run/user/$uid"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
unit=$1
repo=$2
shift 2
while :; do
    case ${1-} in
        MARS_WORKER_PATH_APPEND=*|MARS_WORKER_READ_ONLY_ROOTS=*|MARS_WORKER_CARGO_HOME=*|MARS_WORKER_MEMORY_MAX_BYTES=*|MARS_WORKER_TASKS_MAX=*) export "$1"; shift ;;
        *) break ;;
    esac
done
exec /usr/bin/systemd-run --user --scope --collect --expand-environment=no --unit="$unit" --quiet -p Delegate=yes --working-directory="$repo" -- "$@"
'''

GUEST_RUNTIME_IDENTITY_VERIFY = r'''
import json
import os
import stat
import sys

config_path, root_id = sys.argv[1:3]
identity_path = os.path.join(os.path.dirname(config_path), 'machine-global-runtime-identity.json')
for path in (config_path, identity_path):
    if not path.startswith('/'):
        raise RuntimeError('machine-global identity paths must be absolute')
    current = path
    while current != '/':
        if os.path.islink(current):
            raise RuntimeError('machine-global identity path contains a symlink')
        current = os.path.dirname(current)
    if os.path.lexists(path):
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or info.st_size > 1024 * 1024 or info.st_mode & 0o022):
            raise RuntimeError('machine-global identity file failed metadata/ownership check')
if not os.path.lexists(config_path) or not stat.S_ISREG(os.lstat(config_path).st_mode):
    sys.stderr.write('machine-global config is missing or not a regular file\n')
    sys.exit(2)
if not os.path.lexists(identity_path) or not stat.S_ISREG(os.lstat(identity_path).st_mode):
    sys.stderr.write('machine-global runtime identity sidecar is missing or not a regular file\n')
    sys.exit(2)
with open('/proc/sys/kernel/random/boot_id', 'r', encoding='utf-8') as stream:
    boot_id = stream.read().strip()
with open(config_path, 'r', encoding='utf-8') as stream:
    cfg = json.load(stream)
roots = cfg.get('roots') if isinstance(cfg, dict) else None
if not isinstance(roots, list):
    sys.stderr.write('machine-global config has invalid roots\n')
    sys.exit(2)
matches = [r for r in roots if isinstance(r, dict) and r.get('id') == root_id]
if len(matches) != 1 or not isinstance(matches[0].get('path'), str):
    sys.stderr.write(f'machine-global config missing declared root {root_id!r}\n')
    sys.exit(2)
declared = matches[0]['path']
with open(identity_path, 'r', encoding='utf-8') as stream:
    recorded = json.load(stream)
if (not isinstance(recorded, dict) or type(recorded.get('schema')) is not int or
        recorded.get('schema') != 1):
    raise RuntimeError('runtime identity sidecar has invalid schema')
if not os.path.isdir(declared) or os.path.islink(declared):
    sys.stderr.write('declared runtime root is missing or a symlink; re-apply mars-macos-setup.py after reboot\n')
    sys.exit(3)
rt_real = os.path.realpath(declared)
rt_stat = os.lstat(rt_real)
if (declared != rt_real or
        rt_stat.st_uid != os.geteuid() or rt_stat.st_mode & 0o022 or
        recorded.get('canonical_path') != rt_real or
        recorded.get('boot_id') != boot_id or
        recorded.get('device') != rt_stat.st_dev or
        recorded.get('inode') != rt_stat.st_ino):
    sys.stderr.write('declared runtime root identity changed (reboot or replacement); re-apply mars-macos-setup.py for verified reboot recovery\n')
    sys.exit(4)
print('ok')
'''


def verify_guest_runtime_identity(vm, config_path, root_id, run):
    res = run(lima_shell_prefix(vm, '/') +
              ['/usr/bin/python3', '-I', '-c', GUEST_RUNTIME_IDENTITY_VERIFY, config_path, root_id],
              capture=True, timeout=15)
    require(res.returncode == 0 and isinstance(res.stdout, str) and res.stdout.strip() == 'ok',
            'Guest runtime identity verification failed: '
            + (res.stderr or res.stdout or 'unknown').strip())


def verify_guest_isolation(vm, run):
    result = run(lima_shell_prefix(vm, '/') + ['/bin/sh', '-c', GUEST_ISOLATION_PROBE],
                 capture=True, timeout=15)
    require(result.returncode == 0 and isinstance(result.stdout, str) and
            result.stdout.strip() == 'ok',
            'Guest isolation check failed: ' + (result.stdout or result.stderr or 'unknown').strip())


def verify_guest_paths_and_separation(vm, repo, state_dir, authority, run):
    paths = [('repo', repo)]
    if state_dir is not None:
        paths.append(('state_dir', state_dir))
    if '--machine-global-config' in authority:
        paths.append(('machine_global_config', authority['--machine-global-config']))
    if '--config' in authority:
        paths.append(('machine_global_config', authority['--config']))
    if '--worktree-root' in authority:
        paths.append(('worktree_root', authority['--worktree-root']))

    output = probe_output(
        run,
        lima_shell_prefix(vm, '/') + ['/usr/bin/python3', '-I', '-c', GUEST_PATH_MOUNT_PROBE] +
        [value for _, value in paths],
    )
    try:
        entries = json.loads(output)
    except ValueError as exc:
        raise Refusal('Malformed guest path mount probe output') from exc
    require(isinstance(entries, list) and len(entries) == len(paths),
            'Unexpected guest path mount probe entry count')
    resolved_map = {}
    for (label, _raw), entry in zip(paths, entries):
        require(isinstance(entry, dict), 'Invalid guest path mount entry')
        resolved = entry.get('resolved')
        fstype = entry.get('fstype')
        target = entry.get('target')
        require(clean_text(resolved) and resolved.startswith('/'),
                f'Guest {label} resolved path is invalid')
        require(not is_macos_share_path(resolved),
                f'Guest {label} resolves into a macOS host share: {resolved}')
        require(clean_text(target) and not is_macos_share_path(target),
                f'Guest {label} mount target is a macOS host share: {target}')
        require(fstype in GUEST_LOCAL_PERSISTENT_FSTYPES,
                f'Guest {label} requires a local persistent filesystem '
                f'(ext4/xfs/btrfs), observed {fstype!r}')
        resolved_map[label] = resolved

    check_separation(resolved_map.get('state_dir'), resolved_map.get('repo'),
                     'Resolved --state-dir overlaps resolved --repo')
    check_separation(resolved_map.get('worktree_root'), resolved_map.get('repo'),
                     'Resolved --worktree-root overlaps resolved --repo')
    check_separation(resolved_map.get('worktree_root'), resolved_map.get('state_dir'),
                     'Resolved --worktree-root overlaps resolved --state-dir')
    return resolved_map


def check_two_manager_clearance(vm, run):
    """Require both user and system systemd managers to succeed and report zero MARS units."""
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
                f'Leftover MARS units detected in guest {label} systemd manager: '
                + stripped.splitlines()[0]
            )


def resolve_guest_mars(vm, repo, run):
    result = run(lima_shell_prefix(vm, '/') +
                 ['/usr/bin/python3', '-I', '-c', GUEST_MARS_LOOKUP, repo],
                 capture=True, timeout=15)
    require(result.returncode == 0 and isinstance(result.stdout, str),
            'No trusted default guest MARS found; install MARS or pass --guest-mars')
    return executable(re.sub(r'\r?\n\Z', '', result.stdout))


def guest_worker_settings(vm, run, env):
    keys = (WORKER_PATH_APPEND, WORKER_READ_ONLY_ROOTS, WORKER_CARGO_HOME)
    result = run(lima_shell_prefix(vm, '/') +
                 ['/usr/bin/python3', '-I', '-c', GUEST_WORKER_RUST_PROBE, GUEST_RUST_BIN, *keys],
                 capture=True, timeout=15)
    require(result.returncode == 0 and isinstance(result.stdout, str),
            'Guest Rust publication check failed: ' + (result.stderr or 'unknown').strip())
    settings = json.loads(result.stdout)
    require(isinstance(settings, list) and len(settings) == 4 and type(settings[0]) is bool
            and all(isinstance(value, str) for value in settings[1:]),
            'Guest Rust publication check returned invalid settings')
    rust_present, path, roots, guest_cargo = settings
    cargo = env.get(WORKER_CARGO_HOME, guest_cargo)
    # The isolated views need the symlink targets and libraries as well as bin.
    rust_root = os.path.dirname(GUEST_RUST_BIN)
    assignments = []
    for key, guest_value, host_value, default in (
        (WORKER_PATH_APPEND, path, env.get(WORKER_PATH_APPEND, ''), GUEST_RUST_BIN if rust_present else ''),
        (WORKER_READ_ONLY_ROOTS, roots, '', rust_root if rust_present or cargo == f'{rust_root}/cargo' else ''),
    ):
        if default or host_value:
            values = (guest_value, host_value, default)
            entries = dict.fromkeys(entry for value in values if value for entry in value.split(':'))
            require('' not in entries, f'{key} contains an empty path entry')
            assignments.append(f'{key}=' + ':'.join(entries))
    if cargo or WORKER_CARGO_HOME in env:
        assignments.append(f'{WORKER_CARGO_HOME}={cargo}')
    for key, minimum, maximum, description in (
        (
            WORKER_MEMORY_MAX_BYTES,
            WORKER_MEMORY_MAX_BYTES_MIN,
            WORKER_MEMORY_MAX_BYTES_MAX,
            'decimal byte count',
        ),
        (
            WORKER_TASKS_MAX,
            WORKER_TASKS_MAX_MIN,
            WORKER_TASKS_MAX_MAX,
            'decimal task count',
        ),
    ):
        raw = env.get(key)
        if raw is None or raw == '':
            continue
        require(
            isinstance(raw, str) and len(raw) <= 64 and raw.isascii() and raw.isdigit(),
            f'{key} must be a {description} from {minimum} through {maximum}',
        )
        parsed = int(raw)
        require(
            minimum <= parsed <= maximum,
            f'{key} must be a {description} from {minimum} through {maximum}',
        )
        assignments.append(f'{key}={parsed}')
    return assignments


def version_identity(value):
    require(isinstance(value, str) and 0 < len(value) <= 4096,
            'MARS version is missing or too long')
    value = re.sub(r'\r?\n\Z', '', value).replace('\r\n', '\n')
    lines = value.split('\n')
    require(len(lines) in (4, 5),
            'MARS version requires a four- or five-line structured build identity')
    require(all(clean_text(line) for line in lines),
            'MARS version is missing or contains controls')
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
            'MARS structured version requires valid identity fields, a known '
            'source_revision and clean source_state')
    require(header == package[1], 'MARS header and package_version differ')
    return header, package[1], revision[1], state[1]


def check_guest_command(vm, guest_mars, name, run):
    if name in ('--version', '--help'):
        return
    if name in ('supervise', 'orchestrate', 'agent'):
        # Hidden top-level commands in Rust are not listed in root `--help`; verify via subcommand help.
        res = run(lima_shell_prefix(vm, '/') + [guest_mars, name, '--help'],
                  capture=True, timeout=15)
        require(res.returncode == 0,
                f'Guest MARS does not support {name}; install a build with this command')
        return
    output = probe_output(run, lima_shell_prefix(vm, '/') + [guest_mars, '--help'])
    _, _, commands = ('\n' + output.replace('\r\n', '\n')).partition('\nCommands:\n')
    row = re.compile(r'  ' + re.escape(name) + r'(?: {2,}.*)?')
    for line in commands.split('\n'):
        if not line.startswith('  '):
            break
        if row.fullmatch(line):
            return
    raise Refusal(f'Guest MARS root help does not advertise {name}; install a build with this command')


def probe_guest_version(vm, guest_mars, run):
    return probe_output(run, lima_shell_prefix(vm, '/') + [guest_mars, '--version'])


def probe_macos_version(macos_mars, run):
    return probe_output(run, [macos_mars, '--version'])


def vm_record_path(lock_dir, vm):
    return os.path.join(lock_dir, f'{vm}.vm-record')


def verify_vm_ownership(lock_dir, vm, run):
    """Verify existing VM matches mars-macos-setup ownership record and live /etc/machine-id."""
    record_path = vm_record_path(lock_dir, vm)
    require(os.path.lexists(record_path), f'VM ownership record missing: {record_path}')
    info = os.lstat(record_path)
    import stat as stat_mod
    require(stat_mod.S_ISREG(info.st_mode),
            f'VM ownership record must be a regular non-symlink file: {record_path}')
    with open(record_path, 'r', encoding='utf-8') as stream:
        lines = stream.read().splitlines()
    fields = {}
    for line in lines:
        if '=' in line and not line.startswith('NAME'):
            key, _, val = line.partition('=')
            if key in ('created_by', 'created_at', 'provider', 'name', 'machine_id'):
                require(key not in fields, f'Duplicate key {key!r} in VM record')
                fields[key] = val
    require(fields.get('created_by') == 'mars-macos-setup',
            f'Refusing to execute in VM {vm!r}: ownership record created_by={fields.get("created_by")!r} '
            '(expected \'mars-macos-setup\')')
    require(fields.get('provider') == 'lima',
            f'Refusing to execute in VM {vm!r}: ownership record provider is not lima')
    require(fields.get('name') == vm,
            f'Refusing to execute in VM {vm!r}: ownership record name mismatch')
    recorded_id = fields.get('machine_id', '')
    require(bool(re.fullmatch(r'[0-9a-f]{32}', recorded_id)) and recorded_id != '0' * 32,
            f'VM ownership record has invalid machine_id for {vm!r}')
    live_id = probe_output(run, lima_shell_prefix(vm, '/') + ['/bin/cat', '/etc/machine-id']).strip()
    require(bool(re.fullmatch(r'[0-9a-f]{32}', live_id)) and live_id != '0' * 32,
            f'VM {vm!r} live /etc/machine-id is invalid')
    require(live_id == recorded_id,
            f'VM {vm!r} live /etc/machine-id does not match recorded ownership file')


def vm_lock_path(lock_dir, vm):
    return os.path.join(lock_dir, f'.mars-macos-vm-{vm}.lock')


def vm_creating_path(lock_dir, vm):
    return os.path.join(lock_dir, f'.mars-macos-vm-{vm}.creating')


def vm_active_path(lock_dir, vm):
    return os.path.join(lock_dir, f'.mars-macos-vm-{vm}.active')


@contextmanager
def acquire_vm_lock(lock_dir, vm, exclusive=True):
    require(fcntl is not None, 'POSIX fcntl locking is required for VM execution')
    path = vm_lock_path(lock_dir, vm)
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        mode = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
        try:
            fcntl.flock(fd, mode)
        except BlockingIOError as exc:
            kind = 'exclusive' if exclusive else 'shared'
            raise Refusal(f'Could not acquire {kind} VM lock for {vm}: another invocation is active') from exc
        yield path
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def create_marker_exclusive(path, payload):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        raise Refusal(f'Unresolved state marker already exists: {path}') from exc
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(json.dumps(payload, sort_keys=True) + '\n')


def needs_delegated_scope(arguments):
    return (bool(arguments) and arguments not in (['--version'], ['--help'])
            and not is_strict_help_invocation(arguments))


def launch_command(vm, repo, mars, arguments, state_dir=None, scope_unit=None, worker_settings=()):
    prefix = lima_shell_prefix(vm, repo)
    global_arguments = [] if state_dir is None else ['--state-dir', state_dir]
    guest_command = [mars] + global_arguments + arguments
    if needs_delegated_scope(arguments):
        role = 'doctor' if arguments[:1] == ['doctor'] else 'run'
        unit = scope_unit or make_scope_unit(role)
        return prefix + ['/bin/sh', '-c', SCOPE_SCRIPT, 'mars-macos-run',
                         unit, repo, *worker_settings] + guest_command
    return prefix + guest_command


def redact_plan_argv(argv, arguments):
    redacted = []
    skip_next = False
    for tok in argv:
        if skip_next:
            redacted.append('<redacted>')
            skip_next = False
        elif tok == '--token':
            redacted.append(tok)
            skip_next = True
        elif tok.startswith('--token='):
            redacted.append('--token=<redacted>')
        else:
            redacted.append(tok)
    if arguments[:2] == ['machine-global', 'release']:
        # Redact the 2nd positional operand (`<token>`) after `machine-global release <owner> <token>`,
        # recognizing `--` and distinguishing real options from hyphen-leading owners like `-` or `-worker`.
        start = len(redacted) - len(arguments)
        pos_count = 0
        after_dd = False
        idx = start + 2
        while idx < len(redacted):
            tok = redacted[idx]
            if not after_dd:
                if tok == '--':
                    after_dd = True
                    idx += 1
                    continue
                if tok == '--config':
                    idx += 2
                    continue
                if tok.startswith('--config=') or tok in ('--json', '--help', '-h'):
                    idx += 1
                    continue
            pos_count += 1
            if pos_count >= 2:
                redacted[idx] = '<redacted>'
            idx += 1
    return redacted


def emit_warning(stderr, code, message, **fields):
    print(json.dumps(dict(schema=1, level='warning', code=code,
                          message=message, **fields), sort_keys=True), file=stderr)


def main(argv=None, run=None, lock_manager=None, env=None, stdout=None, stderr=None):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    run = command if run is None else run
    lock_manager = acquire_vm_lock if lock_manager is None else lock_manager
    env = os.environ if env is None else env
    argv = list(sys.argv[1:] if argv is None else argv)
    separator = argv.index('--') if '--' in argv else len(argv)
    arguments = argv[separator + 1:]

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--vm', default=None,
                        help=f'Explicit Lima VM name (default: {DEFAULT_VM_NAME}, or existing '
                             f'{LEGACY_VM_NAME} if present; also honors MARS_LIMA_VM)')
    parser.add_argument('--repo', required=True,
                        help='Guest-private absolute Linux repository path')
    parser.add_argument('--macos-mars',
                        help='Optional local macOS mars binary for version parity check')
    parser.add_argument('--guest-mars',
                        help='Optional explicit guest mars binary path')
    parser.add_argument('--state-dir', action='append', metavar='LINUX_STATE_ROOT',
                        help='Persistent guest-private repository-state root')
    parser.add_argument('--lock-dir',
                        help='Host directory for per-VM lock and state markers (default: $HOME)')
    parser.add_argument('--auto-config', action='store_true',
                        help='Use the guest setup config and runtime root for runs and re-audits')
    parser.add_argument('--allow-version-mismatch', action='store_true',
                        help='Diagnostic only: allow differing valid clean build identities')
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--plan', action='store_true')
    modes.add_argument('--execute', action='store_true')
    args = parser.parse_args(argv[:separator])

    try:
        vm = resolve_vm_name(args.vm, env)
        repo = linux_private_path(args.repo, '--repo', persistent=True)
        macos_mars = executable(args.macos_mars) if args.macos_mars else None
        guest_mars = executable(args.guest_mars) if args.guest_mars else None
        require(args.state_dir is None or len(args.state_dir) == 1,
                'Duplicate --state-dir refused')
        state_dir = (linux_private_path(args.state_dir[0], '--state-dir', persistent=True)
                     if args.state_dir else None)
        require(not args.allow_version_mismatch or diagnostic_command(arguments, repo),
                '--allow-version-mismatch is restricted to read-only diagnostics '
                '(doctor, --version, --help)')
        if args.auto_config:
            require(not any(arg.partition('=')[0] in (
                '--machine-global-config', '--machine-global-runtime-root-id', '--default-machine-global'
            ) for arg in arguments), '--auto-config conflicts with explicit machine-global options')
        auto_config = args.auto_config and requires_machine_global_flags(arguments)
        if auto_config:
            # Keep plans offline. Repeat argument checks with the authenticated guest path below.
            planned_arguments = with_guest_config(arguments, '/<guest-home>')
            authority = check_arguments(planned_arguments, repo, state_dir)
            if args.plan:
                arguments = planned_arguments
        else:
            authority = check_arguments(arguments, repo, state_dir)
        read_only_low_load = is_managed_low_load_command(arguments, repo)
        scope_unit = (make_scope_unit('doctor' if arguments[:1] == ['doctor'] else 'run')
                      if needs_delegated_scope(arguments) else None)

        if args.plan:
            planned = launch_command(vm, repo, guest_mars or 'mars', arguments,
                                     state_dir=state_dir, scope_unit=scope_unit)
            print(json.dumps({
                'schema': 1,
                'mode': 'plan',
                'vm': vm,
                'repo': repo,
                'state_dir': state_dir,
                'scope_unit': scope_unit,
                'read_only_low_load': read_only_low_load,
                'argv': redact_plan_argv(planned, arguments),
                'version_parity': 'unchecked; execute probes before launch',
            }, sort_keys=True), file=stdout)
            return 0

        if is_managed_mode(env) and not read_only_low_load:
            raise Refusal(
                'Managed execution mode refuses non-low-load commands without a qualified '
                'external supervisor; only verified low-load diagnostics are permitted')

        lock_dir = args.lock_dir or env.get('HOME') or os.path.expanduser('~')
        require(clean_text(lock_dir) and os.path.isdir(lock_dir),
                'Host lock directory must exist')
        vm = resolve_vm_name(args.vm, env, lock_dir=lock_dir, run=run)

        with lock_manager(lock_dir, vm, exclusive=not read_only_low_load):
            creating_marker = vm_creating_path(lock_dir, vm)
            active_marker = vm_active_path(lock_dir, vm)
            stateless_help = arguments in (['--version'], ['--help'])
            require(not os.path.lexists(creating_marker),
                    f'Refusing execution: interrupted VM creation marker exists ({creating_marker})')
            if not stateless_help:
                require(not os.path.lexists(active_marker),
                        f'Refusing execution: unresolved active execution marker exists ({active_marker})')

            verify_vm_ownership(lock_dir, vm, run)
            verify_guest_isolation(vm, run)
            if auto_config:
                home = probe_output(run, lima_shell_prefix(vm, '/') +
                                    ['/usr/bin/python3', '-I', '-c', GUEST_HOME_PROBE])
                arguments = with_guest_config(arguments, home.removesuffix('\n'))
                authority = check_arguments(arguments, repo, state_dir)
            if guest_mars is None:
                guest_mars = resolve_guest_mars(vm, repo, run)
            guest_ver_raw = probe_guest_version(vm, guest_mars, run)
            guest_identity = version_identity(guest_ver_raw)
            if macos_mars is not None:
                native_ver_raw = probe_macos_version(macos_mars, run)
                native_identity = version_identity(native_ver_raw)
                matches = native_identity == guest_identity
                require(matches or args.allow_version_mismatch,
                        'Native macOS and guest MARS versions differ; install matching builds before launch')
                if not matches:
                    emit_warning(stderr, 'version_mismatch_allowed',
                                 'Diagnostic version mismatch override is active',
                                 macos=native_ver_raw, guest=guest_ver_raw)
            check_guest_command(vm, guest_mars, arguments[0], run)

            if not stateless_help:
                verify_guest_paths_and_separation(vm, repo, state_dir, authority, run)

            if not read_only_low_load:
                if '--machine-global-config' in authority and '--machine-global-runtime-root-id' in authority:
                    verify_guest_runtime_identity(
                        vm,
                        authority['--machine-global-config'],
                        authority['--machine-global-runtime-root-id'],
                        run,
                    )
                elif arguments[:1] == ['machine-global'] and '--config' in authority:
                    verify_guest_runtime_identity(vm, authority['--config'], 'runtime', run)
                check_two_manager_clearance(vm, run)
            settings = guest_worker_settings(vm, run, env) if scope_unit is not None else ()
            launch = launch_command(vm, repo, guest_mars, arguments,
                                    state_dir=state_dir, scope_unit=scope_unit,
                                    worker_settings=settings)
            if read_only_low_load:
                return run(launch).returncode

            create_marker_exclusive(active_marker, {
                'schema': 1,
                'vm': vm,
                'command': arguments[0],
                'scope_unit': scope_unit,
                'host_pid': os.getpid(),
            })
            result = run(launch)
            check_two_manager_clearance(vm, run)
            os.unlink(active_marker)
            return result.returncode
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
        print(json.dumps({'schema': 1, 'level': 'error', 'error': str(error)},
                         sort_keys=True), file=stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
