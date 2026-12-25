"""Run MARS in the delegated service only while the host channel is alive."""
import fcntl
import os
import select
import signal
import stat
import subprocess
import sys
import time

LEASE_SECONDS = 15
TERM_GRACE_SECONDS = 5
MAX_PACKET_BYTES = 256 * 1024
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
interrupted = False


def acquire_session_lock(session_dir):
    """Hold a shared flock on `<session_dir>/.lock` without following symlinks."""
    if not os.path.isabs(session_dir):
        raise RuntimeError('session lock path must be absolute')
    fd = os.open('/', DIRECTORY_FLAGS)
    try:
        for part in session_dir.split('/'):
            if not part:
                continue
            if part in ('.', '..'):
                raise RuntimeError('non-canonical session lock path')
            next_fd = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RuntimeError('unsafe session directory')
        lock_fd = os.open(
            '.lock',
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=fd,
        )
    finally:
        os.close(fd)
    try:
        linfo = os.fstat(lock_fd)
        if (not stat.S_ISREG(linfo.st_mode) or linfo.st_nlink != 1
                or linfo.st_uid != os.getuid() or stat.S_IMODE(linfo.st_mode) != 0o600):
            raise RuntimeError('unsafe session lock')
        fcntl.flock(lock_fd, fcntl.LOCK_SH)
        return lock_fd
    except BaseException:
        os.close(lock_fd)
        raise


def interrupt(_signum, _frame):
    global interrupted
    interrupted = True


def exchange(fd, deadline, limit=4096):
    readable, _, _ = select.select([fd], [], [], min(0.25, max(0, deadline - time.monotonic())))
    return os.read(fd, limit) if readable else None


def read_exact(fd, length, deadline):
    data = bytearray()
    while len(data) < length:
        if interrupted or time.monotonic() >= deadline:
            return None
        chunk = exchange(fd, deadline, length - len(data))
        if chunk == b'':
            return None
        if chunk:
            data.extend(chunk)
    return data


def main(command):
    session_lock_dir = None
    if len(command) >= 3 and command[0] == '--session-lock' and command[2] == '--':
        session_lock_dir = command[1]
        command = command[3:]
    if not command:
        return 124
    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupt)
    session_lock_fd = None
    if session_lock_dir is not None:
        try:
            session_lock_fd = acquire_session_lock(session_lock_dir)
        except Exception as error:
            print(f'Lima session lock refused: {error}', file=sys.stderr)
            return 1
    try:
        return _run_supervised(command)
    finally:
        if session_lock_fd is not None:
            os.close(session_lock_fd)


def _run_supervised(command):
    fd = sys.stdin.fileno()
    deadline = time.monotonic() + LEASE_SECONDS

    header = read_exact(fd, 4, deadline)
    if header is None:
        return 124
    size = int.from_bytes(header, 'big')
    if size > MAX_PACKET_BYTES:
        return 124
    input_fd = None
    try:
        if size:
            packet = read_exact(fd, size, deadline)
            if packet is None:
                return 124
            # The authentication capability stays in kernel memory and out
            # of both the guest filesystem and process arguments/environment.
            try:
                input_fd = os.memfd_create('mars-bridge-packet', os.MFD_CLOEXEC)
                with os.fdopen(os.dup(input_fd), 'wb') as stream:
                    stream.write(packet)
            finally:
                packet[:] = bytes(len(packet))
            os.lseek(input_fd, 0, os.SEEK_SET)
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL if input_fd is None else input_fd)
    finally:
        if input_fd is not None:
            os.close(input_fd)
    with child:
        deadline = time.monotonic() + LEASE_SECONDS
        while not interrupted and time.monotonic() < deadline:
            status = child.poll()
            if status is not None:
                return status if status >= 0 else 128 - status
            data = exchange(fd, deadline)
            if data == b'':
                break
            if data:
                deadline = time.monotonic() + LEASE_SECONDS

        print('Lima host lease ended; stopping the delegated command', file=sys.stderr)
        child.terminate()
        try:
            child.wait(timeout=TERM_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
    # systemd stops the remaining service cgroup when this main process exits.
    return 124


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
