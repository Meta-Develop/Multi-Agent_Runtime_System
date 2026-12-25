import json
import os
import re
import stat
import sys

# Read-only: lstat each component and read mountinfo. Nothing is created,
# changed or followed; the native route evaluates the JSON fail-closed.
MAX_MOUNTINFO = 4 * 1024 * 1024
path = sys.argv[1]
result = {'path': path, 'symlink_free': False, 'directory': False,
          'owner_matches': False, 'mode': None, 'mount': None, 'error': None}


def unescape(value):
    return re.sub(rb'\\([0-7]{3})', lambda match: bytes([int(match[1], 8)]), value)


def text(value):
    return value.decode('utf-8', 'strict')


try:
    current = ''
    safe = True
    for part in path.split('/')[1:]:
        current += '/' + part
        # lstat never follows a symlink, so a link component is not a directory.
        if not stat.S_ISDIR(os.lstat(current).st_mode):
            safe = False
            break
    result['symlink_free'] = safe
    if safe:
        info = os.lstat(path)
        result['directory'] = True
        result['owner_matches'] = info.st_uid == os.geteuid()
        result['mode'] = stat.S_IMODE(info.st_mode)
    with open('/proc/self/mountinfo', 'rb') as handle:
        data = handle.read(MAX_MOUNTINFO + 1)
    if len(data) > MAX_MOUNTINFO:
        raise ValueError('mountinfo exceeds its bounded read')
    target = os.fsencode(path)
    best = None
    for line in data.split(b'\n'):
        if not line:
            continue
        fields = line.split(b' ')
        separator = fields.index(b'-')
        point = unescape(fields[4])
        if target == point or target.startswith(point.rstrip(b'/') + b'/'):
            # Later records stack over earlier ones at the same mount point.
            if best is None or len(point) >= len(best[0]):
                best = (point, fields, separator)
    if best is not None:
        point, fields, separator = best
        result['mount'] = {
            'mount_point': text(point),
            'root': text(unescape(fields[3])),
            'filesystem': text(fields[separator + 1]),
            'mount_options': text(fields[5]),
            'superblock_options': text(fields[separator + 3]),
        }
except (OSError, ValueError, IndexError, UnicodeError) as error:
    result['error'] = str(error)
print(json.dumps(result, sort_keys=True))
