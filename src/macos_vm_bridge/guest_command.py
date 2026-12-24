"""Run MARS in the delegated service only while the host channel is alive."""
import os
import select
import signal
import subprocess
import sys
import time

LEASE_SECONDS = 15
TERM_GRACE_SECONDS = 5
interrupted = False


def interrupt(_signum, _frame):
    global interrupted
    interrupted = True


def exchange(fd, deadline):
    readable, _, _ = select.select([fd], [], [], min(0.25, max(0, deadline - time.monotonic())))
    return os.read(fd, 4096) if readable else None


def main(command):
    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupt)
    fd = sys.stdin.fileno()
    deadline = time.monotonic() + LEASE_SECONDS

    while not interrupted and time.monotonic() < deadline:
        data = exchange(fd, deadline)
        if data:
            break
        if data == b'':
            return 124
    else:
        return 124

    with subprocess.Popen(command, stdin=subprocess.DEVNULL) as child:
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
