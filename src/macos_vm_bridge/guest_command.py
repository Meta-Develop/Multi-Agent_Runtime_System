"""Run MARS in the delegated service only while the host channel is alive."""
import os
import select
import signal
import subprocess
import sys
import time

LEASE_SECONDS = 15
TERM_GRACE_SECONDS = 5
MAX_PACKET_BYTES = 256 * 1024
interrupted = False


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
    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupt)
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
