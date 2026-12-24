"""Verify the scripted Lima setup's active runtime binding before dispatch."""
import json
import os
import stat
import sys


def read_private_json(path, uid):
    if os.path.realpath(path) != path:
        raise ValueError('runtime binding path contains a symlink')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
                or info.st_mode & 0o022):
            raise ValueError('runtime binding file fails metadata checks')
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError('runtime binding file exceeds 1 MiB')
    return json.loads(data, object_pairs_hook=unique_keys)


def unique_keys(pairs):
    value = {}
    for key, field in pairs:
        if key in value:
            raise ValueError('runtime binding has duplicate fields')
        value[key] = field
    return value


def verify(config):
    uid = os.geteuid()
    if uid == 0:
        raise ValueError('Lima runtime requires a non-root user')
    identity = os.path.join(os.path.dirname(config), 'machine-global-runtime-identity.json')
    roots = read_private_json(config, uid)['roots']
    recorded = read_private_json(identity, uid)
    runtime = f'/run/user/{uid}/mars-runtime'
    if [root.get('path') for root in roots if root.get('id') == 'runtime'] != [runtime]:
        raise ValueError('machine-global config does not declare the setup runtime')
    if os.path.realpath(runtime) != runtime:
        raise ValueError('guest runtime path contains a symlink')
    info = os.stat(runtime, follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('guest runtime has unsafe ownership or permissions')
    with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as stream:
        boot_id = stream.read().strip()
    if recorded != dict(schema=1, canonical_path=runtime, boot_id=boot_id,
                        device=info.st_dev, inode=info.st_ino):
        raise ValueError('guest runtime identity is stale')


if __name__ == '__main__':
    try:
        verify(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        sys.exit(f'Lima machine-global runtime is unavailable: {exc}')
