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
            # Multi-user Nix may use a root-owned sticky store directory.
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
    # A nested --repo still selects its enclosing checkout. A linked worktree
    # has a .git file, and the exclusion belongs here, where that file lives.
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
