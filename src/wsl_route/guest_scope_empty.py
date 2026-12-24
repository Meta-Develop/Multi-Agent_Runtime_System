# Invoked by both guest stop paths. Only ENOENT for the scope directory
# establishes removal. A failed membership read leaves the stop unconfirmed.
import os
import stat
import sys


def exists(path):
    try:
        os.stat(path)
    except FileNotFoundError:
        return False
    return True


def walk_error(error):
    raise error


def legacy_empty(scope):
    for directory, _, _ in os.walk(scope, onerror=walk_error):
        with open(os.path.join(directory, "cgroup.procs"), "rb") as members:
            if members.read(1):
                return False
    return True


def unified_empty(scope):
    with open(os.path.join(scope, "cgroup.events"), "rb") as events:
        populated = [line.strip() for line in events if line.split()[:1] == [b"populated"]]
    return populated == [b"populated 0"]


def scope_empty(root, group):
    observed = False
    for mount, marker, empty in (
        (root, "cgroup.controllers", unified_empty),
        (os.path.join(root, "unified"), "cgroup.controllers", unified_empty),
        (os.path.join(root, "systemd"), "cgroup.procs", legacy_empty),
    ):
        if not exists(os.path.join(mount, marker)):
            continue
        observed = True
        scope = mount + group
        try:
            metadata = os.stat(scope)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(metadata.st_mode) or not empty(scope):
            return False
    return observed


try:
    sys.exit(0 if scope_empty(*sys.argv[1:]) else 1)
except OSError:
    sys.exit(1)
