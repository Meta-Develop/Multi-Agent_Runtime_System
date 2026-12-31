"""Private guest-native committed candidates; invoked only by the macOS bridge."""
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid

MAX_INPUT_BYTES = 16 * 1024 * 1024
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# Previews are never reopened. One kept longer than this has been abandoned.
PREVIEW_RETENTION_SECONDS = 24 * 60 * 60
# A single guest invocation removes at most this many stale entries.
PRUNE_LIMIT = 32
# Footprint accounting stops after this many directory entries (reported as a lower bound).
FOOTPRINT_ENTRY_BUDGET = 100_000
MAX_PACKED_REFS_BYTES = 1024 * 1024
SESSION_NAME = re.compile('[0-9a-f]{32}')
LOCK_NAME = '.lock'
CREATING_NAME = '.creating'
MANIFEST_TEMP_NAME = 'session.json.tmp'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def private_directory(parent, name):
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
    except FileExistsError:
        pass
    fd = os.open(name, DIRECTORY_FLAGS, dir_fd=parent)
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(fd)
        raise RuntimeError('bridge directory must be owned by the guest user with mode 0700')
    return fd


def open_root(home):
    require(os.path.isabs(home), 'guest home must be absolute')
    fd = os.open('/', DIRECTORY_FLAGS)
    try:
        for part in home.split('/'):
            if not part:
                continue
            require(part not in ('.', '..'), 'non-canonical guest home')
            next_fd = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        root_fd = private_directory(fd, 'mars-bridge-sessions')
    finally:
        os.close(fd)
    try:
        # GNU stat reports ext4 as ext2/ext3. VirtioFS/9p/host shares fail closed.
        filesystem = subprocess.check_output(
            ['stat', '-f', '-c', '%T', f'/proc/self/fd/{root_fd}'],
            pass_fds=(root_fd,), text=True).strip()
        require(sys.platform == 'linux' and filesystem == 'ext2/ext3',
                'bridge sessions require native guest ext4 scratch; host shares are refused')
        return root_fd
    except BaseException:
        os.close(root_fd)
        raise


def git_env():
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null',
               GIT_CONFIG_NOSYSTEM='1', GIT_ATTR_NOSYSTEM='1',
               GIT_NO_REPLACE_OBJECTS='1', GIT_TERMINAL_PROMPT='0')
    return env


def git(repo, *args, **kwargs):
    return subprocess.run(['git', '-C', repo, '-c', 'core.hooksPath=/dev/null',
                           '-c', 'core.attributesFile=/dev/null', *args],
                          env=git_env(), check=True, stdout=subprocess.PIPE, **kwargs).stdout


def validate_tree(repo, head):
    entries = git(repo, 'ls-tree', '-r', '-t', '-z', head).split(b'\0')
    for entry in filter(None, entries):
        header, path = entry.split(b'\t', 1)
        mode, kind, _oid = header.split(b' ')
        parts = path.split(b'/')
        require(all(part not in (b'', b'.', b'..') and part.lower() != b'.git' for part in parts),
                'committed tree contains an unsafe Git metadata path')
        require(parts[0].lower() not in (b'.mars', b'.maco', b'.worktrees'),
                'committed tree collides with private runtime state')
        require(mode in (b'040000', b'100644', b'100755', b'120000', b'160000'),
                'unsupported committed tree mode')
        require(kind in (b'tree', b'blob', b'commit'), 'unsupported committed object type')


def materialize(repo, head, object_format, pack):
    """An exact shallow snapshot: no ancestors, alternate refs, filters or hooks."""
    require(re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', head) is not None, 'invalid source commit')
    require(object_format in ('sha1', 'sha256'), 'unsupported object format')
    os.mkdir(repo, 0o700)
    git(repo, 'init', '-q', '--template=', f'--object-format={object_format}', '-b', 'candidate')
    git(repo, 'index-pack', '--stdin', stdin=pack)
    require(git(repo, 'cat-file', '-t', head).strip() == b'commit', 'source is not a commit')
    validate_tree(repo, head)
    # Mark only this commit shallow. Its original parent IDs remain in the
    # commit object, but no parent/history content is transferred or read.
    with open(os.path.join(repo, '.git', 'shallow'), 'x', encoding='ascii') as stream:
        stream.write(head + '\n')
    git(repo, 'config', 'core.attributesFile', '/dev/null')
    git(repo, 'config', 'core.symlinks', 'true')
    git(repo, 'config', 'core.protectHFS', 'true')
    git(repo, 'config', 'core.protectNTFS', 'true')
    git(repo, 'update-ref', 'refs/heads/candidate', head)
    # Git creates symlinks as leaves and never recursively follows them. No
    # submodules or LFS smudge filters are fetched; containment still guards
    # every active executable, writable and credential path on dispatch.
    git(repo, 'reset', '--hard', '-q', head)


def read_session(root_fd, session, host_id):
    require(re.fullmatch('[0-9a-f]{32}', session) is not None, 'invalid MARS_LIMA_SESSION')
    session_fd = os.open(session, DIRECTORY_FLAGS, dir_fd=root_fd)
    try:
        info = os.fstat(session_fd)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                'unsafe session directory')
        fd = os.open('session.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=session_fd)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
                    and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe session manifest')
            raw = stream.read(65537)
        require(len(raw) <= 65536, 'oversized session manifest')
        record = json.loads(raw)
        require(record.get('schema') == 1 and record.get('session') == session
                and record.get('host_repo_id') == host_id, 'session belongs to another host checkout')
        repo_fd = os.open('repo', DIRECTORY_FLAGS, dir_fd=session_fd)
        os.close(repo_fd)
        return session_fd, record
    except BaseException:
        os.close(session_fd)
        raise


def tree_footprint(session_fd, budget):
    """Allocated bytes below a held directory, never following symlinks.
    `budget` is a one-element list of remaining entries; returns (bytes, complete)."""
    total, complete = 0, True
    stack = [os.dup(session_fd)]
    try:
        while stack:
            fd = stack.pop()
            try:
                with os.scandir(fd) as entries:
                    for entry in entries:
                        if budget[0] <= 0:
                            complete = False
                            break
                        budget[0] -= 1
                        info = entry.stat(follow_symlinks=False)
                        total += info.st_blocks * 512
                        if stat.S_ISDIR(info.st_mode):
                            try:
                                stack.append(os.open(entry.name, DIRECTORY_FLAGS, dir_fd=fd))
                            except OSError:
                                complete = False
            finally:
                os.close(fd)
            if not complete and budget[0] <= 0:
                break
    finally:
        for fd in stack:
            os.close(fd)
    return total, complete


def open_session_lock(session_fd, exclusive=False, nonblocking=False, create=False):
    """Open and lock the private per-session `.lock` file without following symlinks.

    When `create` is False and `.lock` does not exist, returns None.
    Raises BlockingIOError if `nonblocking` is True and another process holds a
    conflicting flock. Raises OSError/RuntimeError on unsafe metadata."""
    if create:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(LOCK_NAME, flags, 0o600, dir_fd=session_fd)
    else:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        try:
            fd = os.open(LOCK_NAME, flags, dir_fd=session_fd)
        except FileNotFoundError:
            return None
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600,
                'unsafe session lock')
        op = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        if nonblocking:
            op |= fcntl.LOCK_NB
        fcntl.flock(fd, op)
        return fd
    except BaseException:
        os.close(fd)
        raise


def creating_marker_mtime(session_fd):
    """Return `.creating` mtime when present, or None when absent.
    Unsafe marker metadata fails closed."""
    try:
        info = os.stat(CREATING_NAME, dir_fd=session_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600,
            'unsafe .creating marker')
    return info.st_mtime


def _open_optional_dir(parent_fd, name):
    try:
        return os.open(name, DIRECTORY_FLAGS, dir_fd=parent_fd)
    except (FileNotFoundError, NotADirectoryError):
        return None


def has_candidate_ref(session_fd):
    """Check whether `repo/.git` has `refs/heads/candidate` (loose or packed)
    without following symlinks. Suspicious metadata fails closed by raising."""
    repo_fd = _open_optional_dir(session_fd, 'repo')
    if repo_fd is None:
        return False
    git_fd = None
    try:
        git_fd = _open_optional_dir(repo_fd, '.git')
        if git_fd is None:
            return False
        refs_fd = _open_optional_dir(git_fd, 'refs')
        if refs_fd is not None:
            heads_fd = None
            try:
                heads_fd = _open_optional_dir(refs_fd, 'heads')
                if heads_fd is not None:
                    try:
                        info = os.stat('candidate', dir_fd=heads_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        info = None
                    if info is not None:
                        require(stat.S_ISREG(info.st_mode), 'unsafe candidate ref')
                        return True
            finally:
                if heads_fd is not None:
                    os.close(heads_fd)
                os.close(refs_fd)
        try:
            packed_fd = os.open('packed-refs', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                dir_fd=git_fd)
        except FileNotFoundError:
            return False
        with os.fdopen(packed_fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode), 'unsafe packed-refs')
            data = stream.read(MAX_PACKED_REFS_BYTES + 1)
        require(len(data) <= MAX_PACKED_REFS_BYTES, 'oversized packed-refs')
        for line in data.splitlines():
            if not line or line.startswith((b'#', b'^')):
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[1] == b'refs/heads/candidate':
                return True
        return False
    finally:
        if git_fd is not None:
            os.close(git_fd)
        os.close(repo_fd)


def read_manifest(session_fd, session):
    """Return `(record, mtime)` for the exact-name manifest, or `(None, mtime_or_none)`
    when absent or 0-byte (interrupted write). Anything unsafe or unreadable raises
    so the caller retains the entry untouched."""
    try:
        fd = os.open('session.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=session_fd)
    except FileNotFoundError:
        return None, None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe session manifest')
        raw = stream.read(65537)
    require(len(raw) <= 65536, 'oversized session manifest')
    if len(raw) == 0:
        return None, info.st_mtime
    record = json.loads(raw)
    require(record.get('schema') == 1 and record.get('session') == session, 'foreign session manifest')
    return record, info.st_mtime


def prune(root_fd, now=None, retention=PREVIEW_RETENTION_SECONDS, limit=PRUNE_LIMIT):
    """Bounded hygiene for the sessions root.

    Removes only (a) preview sessions whose manifest is older than `retention`
    (previews are never reopened) and (b) incomplete creations older than
    `retention` that carry `.creating` or lack both a valid manifest and
    `refs/heads/candidate`. Active sessions holding `.lock` are never pruned
    and are skipped cleanly. Retained candidate sessions, finished candidates
    missing a manifest, anything foreign, unsafe or unreadable, and every entry
    younger than `retention` are never removed."""
    require(shutil.rmtree.avoids_symlink_attacks, 'safe guest directory cleanup is unavailable')
    now = time.time() if now is None else now
    report = dict(pruned=0, retained=0, retained_bytes=0, bytes_complete=True, errors=[])
    budget = [FOOTPRINT_ENTRY_BUDGET]
    previous = os.open('.', DIRECTORY_FLAGS)
    try:
        os.fchdir(root_fd)
        with os.scandir(root_fd) as listing:
            names = sorted(entry.name for entry in listing)
        for name in names:
            if SESSION_NAME.fullmatch(name) is None:
                continue
            session_fd = None
            lock_fd = None
            try:
                info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) != 0o700):
                    report['errors'].append(f'{name}: not a private session directory; kept')
                    continue
                session_fd = os.open(name, DIRECTORY_FLAGS, dir_fd=root_fd)
                held = os.fstat(session_fd)
                require(held.st_uid == os.getuid() and stat.S_IMODE(held.st_mode) == 0o700,
                        'not a private session directory')
                creating_mtime = creating_marker_mtime(session_fd)
                record, manifest_mtime = read_manifest(session_fd, name)
                if record is None:
                    if creating_mtime is None and has_candidate_ref(session_fd):
                        report['errors'].append(
                            f'{name}: missing or empty session manifest with existing candidate ref; kept'
                        )
                        continue
                    latest_mtime = max(
                        mtime for mtime in (held.st_mtime, creating_mtime, manifest_mtime)
                        if mtime is not None
                    )
                    stale = now - latest_mtime > retention
                elif record.get('preview') is True:
                    latest_mtime = (manifest_mtime if creating_mtime is None
                                    else max(manifest_mtime, creating_mtime))
                    stale = now - latest_mtime > retention
                else:
                    stale = False
                if stale and report['pruned'] < limit:
                    try:
                        lock_fd = open_session_lock(session_fd, exclusive=True, nonblocking=True, create=False)
                    except BlockingIOError:
                        # Actively in use; never prune across VM suspend or clock jumps.
                        stale = False
                if stale and report['pruned'] < limit:
                    live = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
                    require((live.st_dev, live.st_ino) == (held.st_dev, held.st_ino),
                            'session identity changed')
                    try:
                        shutil.rmtree(name)
                    except Exception as error:
                        report['errors'].append(f'{name}: remove failed ({error}); inspect entry')
                        continue
                    report['pruned'] += 1
                    continue
                report['retained'] += 1
                size, complete = tree_footprint(session_fd, budget)
                report['retained_bytes'] += size
                report['bytes_complete'] = report['bytes_complete'] and complete
            except Exception as error:
                report['errors'].append(f'{name}: {error}; kept')
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)
                if session_fd is not None:
                    os.close(session_fd)
    finally:
        os.fchdir(previous)
        os.close(previous)
    return report


def prune_safely(root_fd):
    """Hygiene must never block session creation."""
    try:
        return prune(root_fd)
    except Exception as error:
        return dict(pruned=0, retained=0, retained_bytes=0, bytes_complete=False,
                    errors=[f'prune failed: {error}'])


def create(root_fd, home, host_id, head, object_format, pack, author=(), preview=False):
    session = uuid.uuid4().hex
    os.mkdir(session, 0o700, dir_fd=root_fd)
    # Work relative to the held root so parent path substitution cannot redirect
    # creation, cleanup, Git subprocesses, or the manifest write.
    os.fchdir(root_fd)
    session_fd = None
    lock_fd = None
    try:
        session_fd = os.open(session, DIRECTORY_FLAGS, dir_fd=root_fd)
        lock_fd = open_session_lock(session_fd, exclusive=True, nonblocking=True, create=True)
        creating_fd = os.open(
            CREATING_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=session_fd,
        )
        os.close(creating_fd)
        record = dict(schema=1, session=session, host_repo_id=host_id, head=head,
                      repo=f'{home.rstrip("/")}/mars-bridge-sessions/{session}/repo')
        if preview:
            record['preview'] = True
        repo = f'{session}/repo'
        materialize(repo, head, object_format, pack)
        if author:
            name, email = author
            git(repo, 'config', '--local', '--', 'user.name', name)
            git(repo, 'config', '--local', '--', 'user.email', email)
        fd = os.open(
            MANIFEST_TEMP_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=session_fd,
        )
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(record, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(MANIFEST_TEMP_NAME, 'session.json', src_dir_fd=session_fd, dst_dir_fd=session_fd)
        os.fsync(session_fd)
        os.unlink(CREATING_NAME, dir_fd=session_fd)
        return record
    except BaseException:
        shutil.rmtree(session)
        raise
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        if session_fd is not None:
            os.close(session_fd)


def stage(session_fd, record, name, stream):
    require(re.fullmatch(r'input-[0-9]+(?:\.[A-Za-z0-9]{1,12})?', name) is not None,
            'unsafe staged filename')
    data = stream.read(MAX_INPUT_BYTES + 1)
    require(len(data) <= MAX_INPUT_BYTES, 'operator input exceeds 16 MiB')
    repo_fd = os.open('repo', DIRECTORY_FLAGS, dir_fd=session_fd)
    try:
        state_fd = private_directory(repo_fd, '.mars')
        try:
            inputs_fd = private_directory(state_fd, 'bridge-inputs')
        finally:
            os.close(state_fd)
        try:
            unique_name = f'{uuid.uuid4().hex}-{name}'
            fd = os.open(unique_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=inputs_fd)
            with os.fdopen(fd, 'wb') as output:
                output.write(data)
        finally:
            os.close(inputs_fd)
    finally:
        os.close(repo_fd)
    return dict(path=f'{record["repo"]}/.mars/bridge-inputs/{unique_name}')


def retire_preview(root_fd, session_fd, record, head):
    require(record.get('preview') is True and record.get('head') == head,
            'only the exact preview session can be retired')
    require(shutil.rmtree.avoids_symlink_attacks, 'safe guest directory cleanup is unavailable')
    lock_fd = None
    try:
        try:
            lock_fd = open_session_lock(session_fd, exclusive=True, nonblocking=True, create=False)
        except BlockingIOError as error:
            raise RuntimeError('preview session is actively in use') from error
        os.fchdir(root_fd)
        try:
            live = os.stat(record['session'], follow_symlinks=False)
            held = os.fstat(session_fd)
            require((live.st_dev, live.st_ino) == (held.st_dev, held.st_ino),
                    'preview session identity changed')
            shutil.rmtree(record['session'])
        finally:
            os.chdir('/')
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
    return dict(retired=True)


def _mars_dir_has_only_bridge_inputs(session_fd):
    """Return True iff `repo/.mars` is absent or contains only a `bridge-inputs` directory.
    Never follows symlinks; any unexpected entry type or extra file returns False."""
    repo_fd = os.open('repo', DIRECTORY_FLAGS, dir_fd=session_fd)
    try:
        try:
            mars_fd = os.open('.mars', DIRECTORY_FLAGS, dir_fd=repo_fd)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        try:
            with os.scandir(mars_fd) as entries:
                for entry in entries:
                    if entry.name != 'bridge-inputs':
                        return False
                    info = entry.stat(follow_symlinks=False)
                    if not stat.S_ISDIR(info.st_mode):
                        return False
            return True
        finally:
            os.close(mars_fd)
    finally:
        os.close(repo_fd)


def retire_if_untouched(root_fd, session_fd, record, head):
    """Acquire nonblocking exclusive `.lock` and retire the session ONLY if:
    (1) `git rev-parse HEAD == record["head"]`
    (2) `git status --porcelain` (excluding `.mars`) is empty
    (3) no extra branches/tags/refs exist beyond initial `refs/heads/candidate` at `head`
    (4) `.mars/` inside the repo (if present) contains nothing outside `bridge-inputs/`.
    Otherwise leave the session untouched and report `retained`."""
    require(record.get('head') == head, 'session head mismatch')
    require(shutil.rmtree.avoids_symlink_attacks, 'safe guest directory cleanup is unavailable')
    lock_fd = None
    previous = os.open('.', DIRECTORY_FLAGS)
    try:
        try:
            lock_fd = open_session_lock(session_fd, exclusive=True, nonblocking=True, create=False)
        except BlockingIOError:
            return dict(retired=False, status='retained', reason='active')
        if lock_fd is None:
            return dict(retired=False, status='retained', reason='missing_lock')
        os.fchdir(root_fd)
        held = os.fstat(session_fd)
        require(held.st_uid == os.getuid() and stat.S_IMODE(held.st_mode) == 0o700,
                'unsafe session directory')
        repo_rel = f'{record["session"]}/repo'
        try:
            current_head = git(repo_rel, 'rev-parse', 'HEAD').decode('ascii', errors='strict').strip()
            if current_head != record['head']:
                return dict(retired=False, status='retained', reason='head_changed')
            sym_head = git(repo_rel, 'symbolic-ref', '-q', 'HEAD').decode('utf-8', errors='strict').strip()
            if sym_head != 'refs/heads/candidate':
                return dict(retired=False, status='retained', reason='branch_changed')
            status_out = git(repo_rel, 'status', '--porcelain', '--', '.', ':(exclude).mars')
            if status_out.strip():
                return dict(retired=False, status='retained', reason='working_tree_dirty')
            refs_out = git(repo_rel, 'for-each-ref', '--format=%(refname) %(objectname)').decode(
                'utf-8', errors='strict'
            )
            refs = [line for line in refs_out.splitlines() if line]
            if refs != [f'refs/heads/candidate {record["head"]}']:
                return dict(retired=False, status='retained', reason='refs_changed')
        except (subprocess.CalledProcessError, UnicodeDecodeError):
            return dict(retired=False, status='retained', reason='git_check_failed')
        if not _mars_dir_has_only_bridge_inputs(session_fd):
            return dict(retired=False, status='retained', reason='mars_evidence_present')
        live = os.stat(record['session'], dir_fd=root_fd, follow_symlinks=False)
        require(
            (live.st_dev, live.st_ino) == (held.st_dev, held.st_ino)
            and live.st_uid == os.getuid()
            and stat.S_IMODE(live.st_mode) == 0o700,
            'session identity changed',
        )
        shutil.rmtree(record['session'])
        return dict(retired=True, status='retired')
    finally:
        os.fchdir(previous)
        os.close(previous)
        if lock_fd is not None:
            os.close(lock_fd)


def main(argv):
    action, home, host_id, *args = argv
    require(re.fullmatch('[0-9a-f]{64}', host_id) is not None, 'invalid host repository identity')
    os.umask(0o077)
    root_fd = open_root(home)
    try:
        if action in ('create', 'create-preview'):
            head, object_format, *author = args
            require(len(author) in (0, 2), 'invalid source author identity arguments')
            hygiene = prune_safely(root_fd)
            result = create(root_fd, home, host_id, head, object_format, sys.stdin.buffer,
                            author, preview=action == 'create-preview')
            result = dict(result, hygiene=hygiene)
        else:
            session_fd, record = read_session(root_fd, args[0], host_id)
            lock_fd = None
            try:
                expected_repo = f'{home.rstrip("/")}/mars-bridge-sessions/{args[0]}/repo'
                require(record['repo'] == expected_repo, 'session repository path changed')
                if action == 'open':
                    require(len(args) == 1, 'unexpected session arguments')
                    require(record.get('preview') is not True, 'preview sessions cannot be reopened')
                    lock_fd = open_session_lock(session_fd, exclusive=False, nonblocking=False, create=True)
                    result = record
                elif action == 'stage':
                    lock_fd = open_session_lock(session_fd, exclusive=False, nonblocking=False, create=True)
                    result = stage(session_fd, record, args[1], sys.stdin.buffer)
                elif action == 'retire-preview':
                    require(len(args) == 2, 'unexpected preview retirement arguments')
                    result = retire_preview(root_fd, session_fd, record, args[1])
                elif action == 'retire-if-untouched':
                    require(len(args) == 2, 'unexpected untouched retirement arguments')
                    result = retire_if_untouched(root_fd, session_fd, record, args[1])
                else:
                    raise RuntimeError('unknown bridge operation')
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)
                os.close(session_fd)
        print(json.dumps(result))
    finally:
        os.close(root_fd)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception as error:
        print(f'macOS candidate bridge refused: {error}', file=sys.stderr)
        sys.exit(1)
