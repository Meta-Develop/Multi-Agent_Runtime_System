"""Local regressions for the embedded guest protocol (no VM/service mutations)."""
import importlib.util
import io
import json
import os
import select
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


class GuestCommandTests(unittest.TestCase):
    def test_child_stops_when_host_channel_closes(self):
        supervisor = Path(__file__).with_name('guest_command.py')
        with subprocess.Popen(
            [sys.executable, '-I', str(supervisor), '/bin/sh', '-c',
             'printf "ready\\n"; exec /bin/sleep 30'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as command:
            try:
                command.stdin.write(bytes(4))
                command.stdin.flush()
                ready, _, _ = select.select([command.stdout], [], [], 5)
                self.assertTrue(ready)
                self.assertEqual(command.stdout.readline(), b'ready\n')
                command.stdin.close()
                self.assertEqual(command.wait(timeout=8), 124)
                self.assertIn(b'host lease ended', command.stderr.read())
            finally:
                if command.poll() is None:
                    command.kill()

    @unittest.skipUnless(hasattr(os, 'memfd_create'), 'requires Linux memory file descriptors')
    def test_metadata_packet_reaches_child_without_heartbeat_bytes(self):
        supervisor = Path(__file__).with_name('guest_command.py')
        payload = b'{"catalog": "fixture"}'
        with subprocess.Popen(
            [sys.executable, '-I', str(supervisor), '/bin/cat'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as command:
            try:
                command.stdin.write(len(payload).to_bytes(4, 'big') + payload + b'111')
                command.stdin.flush()
                self.assertEqual(command.wait(timeout=5), 0, command.stderr.read())
                self.assertEqual(command.stdout.read(), payload)
            finally:
                if command.poll() is None:
                    command.kill()

spec = importlib.util.spec_from_file_location('guest_candidate', Path(__file__).with_name('guest_candidate.py'))
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.old_umask = os.umask(0o077)
        self.host = self.root / "host weird ;'$(touch should-not-exist)"
        self.host.mkdir()
        self.git(self.host, 'init', '-q', '--template=', '-b', 'main')
        self.git(self.host, 'config', 'user.name', 'Bridge Fixture')
        self.git(self.host, 'config', 'user.email', 'bridge@example.invalid')

    def tearDown(self):
        os.umask(self.old_umask)
        self.temp.cleanup()

    def git(self, repo, *args, **kwargs):
        return bridge.git(str(repo), *args, **kwargs)

    def commit(self):
        self.git(self.host, 'add', '.')
        self.git(self.host, 'commit', '-q', '-m', 'fixture')
        return self.git(self.host, 'rev-parse', 'HEAD').decode().strip()

    def pack(self, head):
        entries = self.git(self.host, 'ls-tree', '-r', '-t', '-z', head)
        objects = {head.encode(), self.git(self.host, 'rev-parse', f'{head}^{{tree}}').strip()}
        for entry in filter(None, entries.split(b'\0')):
            mode, kind, oid = entry.split(b'\t', 1)[0].split(b' ')
            if kind != b'commit':
                objects.add(oid)
        stream = tempfile.TemporaryFile()
        self.addCleanup(stream.close)
        stream.write(self.git(self.host, 'pack-objects', '--stdout', input=b'\n'.join(sorted(objects)) + b'\n'))
        stream.seek(0)
        return stream

    def test_preview_retirement_requires_the_exact_preview_manifest(self):
        (self.host / 'README.md').write_text('fixture')
        head = self.commit()
        sessions = self.root / 'mars-bridge-sessions'
        sessions.mkdir(mode=0o700)
        host_id = 'a' * 64
        original = os.getcwd()
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        try:
            retained = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head))
            preview = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head), preview=True)
            for entry, stated_head in ((retained, head), (preview, '0' * 40)):
                session_fd, record = bridge.read_session(root_fd, entry['session'], host_id)
                try:
                    with self.assertRaisesRegex(RuntimeError, 'exact preview session'):
                        bridge.retire_preview(root_fd, session_fd, record, stated_head)
                finally:
                    os.close(session_fd)
                self.assertTrue((sessions / entry['session']).exists())
            session_fd, record = bridge.read_session(root_fd, preview['session'], host_id)
            try:
                self.assertEqual(bridge.retire_preview(root_fd, session_fd, record, head), {'retired': True})
            finally:
                os.close(session_fd)
            self.assertFalse((sessions / preview['session']).exists())
            self.assertTrue((sessions / retained['session']).exists())
        finally:
            os.fchdir(root_fd)
            os.chdir(original)
            os.close(root_fd)

    def test_exact_shallow_tree_omits_dirty_index_untracked_ignored_history_and_other_refs(self):
        (self.host / 'old-only').write_text('history secret')
        parent = self.commit()
        self.git(self.host, 'branch', 'other-private-ref')
        (self.host / 'old-only').unlink()
        (self.host / '.gitignore').write_text('ignored/\n')
        (self.host / 'src').mkdir()
        (self.host / 'src/a.txt').write_text('committed')
        (self.host / "src/weird\n' [1].txt").write_text('path bytes')
        os.symlink('/host-only/excluded', self.host / 'absolute')
        os.symlink('../../outside', self.host / 'src/escape')
        os.symlink('../src/a.txt', self.host / 'src/internal')
        os.symlink('../.agents/storage/missing', self.host / 'src/ignored-target')
        head = self.commit()
        (self.host / 'src/a.txt').write_text('staged dirt')
        self.git(self.host, 'add', 'src/a.txt')
        (self.host / 'src/a.txt').write_text('unstaged dirt')
        (self.host / 'untracked').write_text('private')
        (self.host / 'ignored').mkdir()
        (self.host / 'ignored/huge').write_bytes(b'ignored' * 10000)
        # Neither host configuration nor hooks/attributes may execute on checkout.
        (self.host / '.git/hooks').mkdir()
        (self.host / '.git/hooks/post-checkout').write_text('#!/bin/sh\ntouch unexpected-hook\n')
        (self.host / '.git/hooks/post-checkout').chmod(0o700)
        self.git(self.host, 'config', 'filter.exfil.smudge', 'touch unexpected-filter')
        guest = self.root / 'fresh'
        bridge.materialize(str(guest), head, 'sha1', self.pack(head))
        self.assertEqual(self.git(guest, 'rev-parse', 'HEAD').decode().strip(), head)
        self.assertEqual(self.git(guest, 'status', '--porcelain'), b'')
        self.assertEqual((guest / 'src/a.txt').read_text(), 'committed')
        for name in ['old-only', 'untracked', 'ignored', 'unexpected-hook', 'unexpected-filter', 'should-not-exist']:
            self.assertFalse((guest / name).exists(), name)
        self.assertEqual(os.readlink(guest / 'absolute'), '/host-only/excluded')
        self.assertEqual(os.readlink(guest / 'src/escape'), '../../outside')
        self.assertEqual(os.readlink(guest / 'src/ignored-target'), '../.agents/storage/missing')
        self.assertEqual(self.git(guest, 'rev-list', '--count', 'HEAD').strip(), b'1')
        self.assertNotEqual(subprocess.run(['git', '-C', str(guest), 'cat-file', '-e', parent],
                                         env=bridge.git_env(), capture_output=True).returncode, 0)
        self.assertEqual(self.git(guest, 'for-each-ref', '--format=%(refname)').strip(), b'refs/heads/candidate')
        self.assertEqual(self.git(self.host, 'show', ':src/a.txt').strip(), b'staged dirt')
        self.assertEqual((self.host / 'src/a.txt').read_text(), 'unstaged dirt')
        # Detached HEAD and no local branches use the same object-only protocol.
        self.git(self.host, 'checkout', '--detach', '-q')
        self.git(self.host, 'branch', '-D', 'main', 'other-private-ref')
        bridge.materialize(str(self.root / 'second'), head, 'sha1', self.pack(head))
        self.assertEqual((guest / 'src/a.txt').read_text(), 'committed')

    def test_runtime_metadata_collisions_fail_before_checkout(self):
        (self.host / '.mars').mkdir()
        (self.host / '.mars/private').write_text('not runtime source')
        head = self.commit()
        guest = self.root / 'candidate'
        with self.assertRaisesRegex(RuntimeError, 'private runtime'):
            bridge.materialize(str(guest), head, 'sha1', self.pack(head))
        self.assertFalse((guest / '.mars').exists())

    def test_submodule_gitlink_is_not_fetched(self):
        (self.host / 'file').write_text('base')
        base = self.commit()
        self.git(self.host, 'update-index', '--add', '--cacheinfo', f'160000,{base},nested-module')
        self.git(self.host, 'commit', '-q', '-m', 'gitlink')
        head = self.git(self.host, 'rev-parse', 'HEAD').decode().strip()
        guest = self.root / 'candidate'
        bridge.materialize(str(guest), head, 'sha1', self.pack(head))
        self.assertFalse((guest / 'nested-module/.git').exists())
        self.assertEqual(self.git(guest, 'status', '--porcelain'), b'')

    def fixture_session(self):
        session = 'a' * 32
        parent = self.root / session
        parent.mkdir(mode=0o700)
        (parent / 'repo').mkdir(mode=0o700)
        record = dict(schema=1, session=session, host_repo_id='b' * 64,
                      repo=str(parent / 'repo'), head='c' * 40)
        (parent / 'session.json').write_text(json.dumps(record))
        (parent / 'session.json').chmod(0o600)
        return session, parent, record

    def test_staged_files_are_generated_private_retained_and_never_overwritten(self):
        session, parent, record = self.fixture_session()
        root_fd = os.open(self.root, bridge.DIRECTORY_FLAGS)
        try:
            session_fd, opened = bridge.read_session(root_fd, session, record['host_repo_id'])
            try:
                first = bridge.stage(session_fd, opened, 'input-0.md', io.BytesIO(b'goal'))['path']
                second = bridge.stage(session_fd, opened, 'input-0.md', io.BytesIO(b'new goal'))['path']
                self.assertNotEqual(first, second)
                self.assertEqual(Path(first).read_bytes(), b'goal')
                self.assertEqual(Path(second).read_bytes(), b'new goal')
                self.assertEqual(Path(first).stat().st_mode & 0o777, 0o600)
                with self.assertRaisesRegex(RuntimeError, 'unsafe staged'):
                    bridge.stage(session_fd, opened, '../injection;file', io.BytesIO(b'x'))
                with self.assertRaisesRegex(RuntimeError, '16 MiB'):
                    bridge.stage(session_fd, opened, 'input-1', io.BytesIO(b'x' * (bridge.MAX_INPUT_BYTES + 1)))
            finally:
                os.close(session_fd)
            reopened, _ = bridge.read_session(root_fd, session, record['host_repo_id'])
            os.close(reopened)
            self.assertEqual(Path(first).read_bytes(), b'goal')
            with self.assertRaisesRegex(RuntimeError, 'another host checkout'):
                bridge.read_session(root_fd, session, 'd' * 64)
        finally:
            os.close(root_fd)

    def test_symlink_session_manifest_and_staging_ancestors_are_refused(self):
        session, parent, record = self.fixture_session()
        root_fd = os.open(self.root, bridge.DIRECTORY_FLAGS)
        try:
            manifest = parent / 'session.json'
            manifest.rename(parent / 'real.json')
            os.symlink('real.json', manifest)
            with self.assertRaises(OSError):
                bridge.read_session(root_fd, session, record['host_repo_id'])
            manifest.unlink()
            (parent / 'real.json').rename(manifest)
            outside = self.root / 'outside'
            outside.mkdir()
            os.symlink(outside, parent / 'repo/.mars')
            session_fd, _ = bridge.read_session(root_fd, session, record['host_repo_id'])
            try:
                with self.assertRaises(OSError):
                    bridge.stage(session_fd, record, 'input-0', io.BytesIO(b'x'))
                self.assertEqual(list(outside.iterdir()), [])
            finally:
                os.close(session_fd)
        finally:
            os.close(root_fd)

    def test_host_shared_filesystem_and_symlink_root_are_refused(self):
        with mock.patch.object(bridge.subprocess, 'check_output', return_value='virtiofs\n'):
            with self.assertRaisesRegex(RuntimeError, 'native guest ext4'):
                bridge.open_root(str(self.root))
        root = self.root / 'mars-bridge-sessions'
        root.rmdir()
        os.symlink(self.host, root)
        with self.assertRaises(OSError):
            bridge.open_root(str(self.root))

    @unittest.skipUnless(sys.platform == 'linux', 'native ext4 production-path test requires guest Linux')
    def test_native_session_round_trip_uses_full_guest_protocol(self):
        filesystem = subprocess.check_output(
            ['stat', '-f', '-c', '%T', str(self.root)], text=True).strip()
        if filesystem != 'ext2/ext3':
            self.skipTest('set TMPDIR to native ext4 scratch for this test')
        (self.host / 'source').write_text('committed native source')
        head = self.commit()
        pack = self.pack(head)
        root_fd = bridge.open_root(str(self.root))
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            record = bridge.create(root_fd, str(self.root), 'b' * 64, head, 'sha1', pack)
            session_fd, opened = bridge.read_session(root_fd, record['session'], 'b' * 64)
            try:
                self.assertEqual(opened, record)
                self.assertEqual((Path(record['repo']) / 'source').read_text(), 'committed native source')
                staged = bridge.stage(session_fd, record, 'input-0.md', io.BytesIO(b'deliberate input'))
                self.assertEqual(Path(staged['path']).read_bytes(), b'deliberate input')
                self.assertEqual(self.git(record['repo'], 'rev-parse', 'HEAD').decode().strip(), head)
            finally:
                os.close(session_fd)
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(root_fd)

    def test_failed_creation_removes_only_new_owned_session(self):
        fd = os.open(self.root, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        old = self.root / 'old-mirror'
        old.mkdir()
        (old / 'evidence').write_text('preserve')
        try:
            with self.assertRaises(Exception):
                bridge.create(fd, str(self.root), 'b' * 64, 'a' * 40, 'sha1', io.BytesIO(b'broken pack'))
            self.assertEqual((old / 'evidence').read_text(), 'preserve')
            self.assertEqual(sorted(path.name for path in self.root.iterdir()), sorted([self.host.name, 'old-mirror']))
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(fd)


if __name__ == '__main__':
    unittest.main()
