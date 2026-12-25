"""Local regressions for the embedded guest protocol (no VM/service mutations)."""
import fcntl
import importlib.util
import io
import json
import os
import select
import subprocess
import sys
import tempfile
import time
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

    def sessions_root(self):
        sessions = self.root / 'mars-bridge-sessions'
        sessions.mkdir(mode=0o700)
        return sessions

    def age(self, path, seconds):
        old = time.time() - seconds
        os.utime(path, (old, old), follow_symlinks=False)

    def test_prune_removes_only_stale_previews_and_incomplete_creations(self):
        (self.host / 'README.md').write_text('fixture')
        head = self.commit()
        sessions = self.sessions_root()
        host_id = 'a' * 64
        week = 7 * 24 * 3600
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            stale_preview = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head), preview=True)
            fresh_preview = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head), preview=True)
            candidate = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head))
            (sessions / candidate['session'] / 'repo' / 'evidence').write_text('uncollected candidate evidence')
            self.age(sessions / stale_preview['session'] / 'session.json', week)
            self.age(sessions / candidate['session'] / 'session.json', week)
            # An interrupted creation leaves a private directory without a manifest.
            stale_orphan = '1' * 32
            fresh_orphan = '2' * 32
            for name in (stale_orphan, fresh_orphan):
                (sessions / name).mkdir(mode=0o700)
                (sessions / name / 'repo').mkdir(mode=0o700)
            self.age(sessions / stale_orphan, week)
            # Foreign, unsafe or unreadable entries are kept untouched.
            (sessions / 'not-a-session').mkdir()
            wide = '3' * 32
            (sessions / wide).mkdir(mode=0o755)
            (sessions / wide).chmod(0o755)
            outside = self.root / 'outside-target'
            outside.mkdir()
            (outside / 'keep').write_text('must survive')
            os.symlink(outside, sessions / ('4' * 32))
            garbled = '5' * 32
            (sessions / garbled).mkdir(mode=0o700)
            (sessions / garbled / 'session.json').write_text('{not json')
            (sessions / garbled / 'session.json').chmod(0o600)
            self.age(sessions / garbled / 'session.json', week)
            self.age(sessions / garbled, week)

            cwd_before = os.getcwd()
            report = bridge.prune(root_fd)

            self.assertEqual(report['pruned'], 2, report)
            self.assertFalse((sessions / stale_preview['session']).exists())
            self.assertFalse((sessions / stale_orphan).exists())
            self.assertTrue((sessions / fresh_preview['session']).exists())
            self.assertTrue((sessions / fresh_orphan).exists())
            self.assertEqual((sessions / candidate['session'] / 'repo' / 'evidence').read_text(),
                             'uncollected candidate evidence')
            self.assertTrue((sessions / 'not-a-session').exists())
            self.assertTrue((sessions / wide).exists())
            self.assertEqual((outside / 'keep').read_text(), 'must survive')
            self.assertTrue((sessions / garbled).exists())
            # candidate + fresh preview + fresh orphan are counted; unsafe entries are reported.
            self.assertEqual(report['retained'], 3, report)
            self.assertGreater(report['retained_bytes'], 0)
            self.assertTrue(report['bytes_complete'])
            self.assertEqual(len(report['errors']), 3, report)
            self.assertEqual(bridge.prune(root_fd)['pruned'], 0)
            self.assertEqual(os.getcwd(), cwd_before)
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(root_fd)

    def test_prune_is_bounded_and_never_removes_a_candidate_however_old(self):
        sessions = self.sessions_root()
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            (self.host / 'README.md').write_text('fixture')
            head = self.commit()
            candidates = [bridge.create(root_fd, str(self.root), 'a' * 64, head, 'sha1', self.pack(head))
                          for _ in range(2)]
            for record in candidates:
                self.age(sessions / record['session'] / 'session.json', 365 * 24 * 3600)
                self.age(sessions / record['session'], 365 * 24 * 3600)
            orphans = [f'{index:032x}' for index in range(1, 8)]
            for name in orphans:
                (sessions / name).mkdir(mode=0o700)
                self.age(sessions / name, 3 * 24 * 3600)
            report = bridge.prune(root_fd, limit=3)
            self.assertEqual(report['pruned'], 3)
            self.assertEqual(sum((sessions / name).exists() for name in orphans), 4)
            self.assertEqual(report['retained'], 2 + 4)
            self.assertEqual(bridge.prune(root_fd, limit=100)['pruned'], 4)
            for record in candidates:
                self.assertTrue((sessions / record['session'] / 'repo' / '.git').is_dir())
            # A footprint budget exhausted mid-walk is reported as a lower bound.
            with mock.patch.object(bridge, 'FOOTPRINT_ENTRY_BUDGET', 3):
                report = bridge.prune(root_fd)
            self.assertFalse(report['bytes_complete'])
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(root_fd)

    def test_create_prunes_before_creating_and_reports_hygiene_without_blocking(self):
        sessions = self.sessions_root()
        stale = '6' * 32
        (sessions / stale).mkdir(mode=0o700)
        self.age(sessions / stale, 3 * 24 * 3600)
        (self.host / 'README.md').write_text('fixture')
        head = self.commit()
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            with mock.patch.object(bridge.subprocess, 'check_output', return_value='ext2/ext3\n'), \
                    mock.patch.object(bridge, 'open_root', return_value=root_fd), \
                    mock.patch.object(sys, 'stdin', mock.Mock(buffer=self.pack(head))), \
                    mock.patch('builtins.print') as printed:
                bridge.main(['create', str(self.root), 'b' * 64, head, 'sha1'])
            result = json.loads(printed.call_args.args[0])
            self.assertEqual(result['hygiene']['pruned'], 1)
            self.assertFalse((sessions / stale).exists())
            self.assertTrue((sessions / result['session'] / 'repo').is_dir())
            # The persisted manifest does not carry transient hygiene output.
            self.assertNotIn('hygiene', json.loads((sessions / result['session'] / 'session.json').read_text()))
            with mock.patch.object(bridge, 'prune', side_effect=RuntimeError('boom')):
                failed = bridge.prune_safely(root_fd)
            self.assertEqual(failed['pruned'], 0)
            self.assertIn('prune failed: boom', failed['errors'][0])
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            try:
                os.close(root_fd)
            except OSError:
                pass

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

    def test_active_flock_prevents_pruning_even_when_stale(self):
        (self.host / 'README.md').write_text('fixture')
        head = self.commit()
        sessions = self.sessions_root()
        host_id = 'a' * 64
        week = 7 * 24 * 3600
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            preview = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head), preview=True)
            preview_dir = sessions / preview['session']
            # Create leaves no .creating or temp manifest behind, and creates private .lock.
            self.assertFalse((preview_dir / bridge.CREATING_NAME).exists())
            self.assertFalse((preview_dir / bridge.MANIFEST_TEMP_NAME).exists())
            self.assertEqual((preview_dir / bridge.LOCK_NAME).stat().st_mode & 0o777, 0o600)
            self.age(preview_dir / 'session.json', week)
            self.age(preview_dir, week)

            # Hold a shared flock via guest_command.py --session-lock (simulating live plan/doctor across suspend).
            supervisor = Path(__file__).with_name('guest_command.py')
            with subprocess.Popen(
                [sys.executable, '-I', str(supervisor), '--session-lock', str(preview_dir), '--',
                 '/bin/sh', '-c', 'printf "locked\\n"; exec /bin/sleep 30'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ) as command:
                try:
                    command.stdin.write(bytes(4))
                    command.stdin.flush()
                    ready, _, _ = select.select([command.stdout], [], [], 5)
                    self.assertTrue(ready)
                    self.assertEqual(command.stdout.readline(), b'locked\n')

                    report = bridge.prune(root_fd)
                    self.assertEqual(report['pruned'], 0, report)
                    self.assertEqual(report['retained'], 1, report)
                    self.assertEqual(report['errors'], [], report)
                    self.assertTrue(preview_dir.exists())

                    # Active preview cannot be retired while locked either.
                    session_fd, record = bridge.read_session(root_fd, preview['session'], host_id)
                    try:
                        with self.assertRaisesRegex(RuntimeError, 'actively in use'):
                            bridge.retire_preview(root_fd, session_fd, record, head)
                    finally:
                        os.close(session_fd)

                    command.stdin.close()
                    command.wait(timeout=8)
                finally:
                    if command.poll() is None:
                        command.kill()
                        command.wait(timeout=5)

            # Once the live command exits, the stale preview is pruned normally.
            report = bridge.prune(root_fd)
            self.assertEqual(report['pruned'], 1, report)
            self.assertFalse(preview_dir.exists())

            # Exclusive flock on an in-progress creation (.creating) also prevents pruning across clock jump.
            creating_id = 'c' * 32
            creating_dir = sessions / creating_id
            creating_dir.mkdir(mode=0o700)
            (creating_dir / bridge.CREATING_NAME).write_bytes(b'')
            (creating_dir / bridge.CREATING_NAME).chmod(0o600)
            lock_path = creating_dir / bridge.LOCK_NAME
            lock_path.write_bytes(b'')
            lock_path.chmod(0o600)
            self.age(creating_dir / bridge.CREATING_NAME, week)
            self.age(creating_dir, week)
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                report = bridge.prune(root_fd)
                self.assertEqual(report['pruned'], 0, report)
                self.assertEqual(report['retained'], 1, report)
                self.assertEqual(report['errors'], [], report)
                self.assertTrue(creating_dir.exists())
            finally:
                os.close(lock_fd)
            report = bridge.prune(root_fd)
            self.assertEqual(report['pruned'], 1, report)
            self.assertFalse(creating_dir.exists())
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(root_fd)

    def test_finished_candidate_with_missing_or_empty_manifest_is_preserved(self):
        (self.host / 'README.md').write_text('fixture')
        head = self.commit()
        sessions = self.sessions_root()
        host_id = 'a' * 64
        week = 7 * 24 * 3600
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            # Candidate 1: loose refs/heads/candidate, missing session.json.
            loose = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head))
            loose_dir = sessions / loose['session']
            (loose_dir / 'session.json').unlink()
            self.age(loose_dir, week)

            # Candidate 2: packed refs/heads/candidate, 0-byte session.json (no .creating).
            packed = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head))
            packed_dir = sessions / packed['session']
            self.git(packed_dir / 'repo', 'pack-refs', '--all', '--prune')
            self.assertFalse((packed_dir / 'repo' / '.git' / 'refs' / 'heads' / 'candidate').exists())
            (packed_dir / 'session.json').write_bytes(b'')
            (packed_dir / 'session.json').chmod(0o600)
            self.age(packed_dir / 'session.json', week)
            self.age(packed_dir, week)

            report = bridge.prune(root_fd)
            self.assertEqual(report['pruned'], 0, report)
            self.assertTrue(loose_dir.exists())
            self.assertTrue(packed_dir.exists())
            self.assertEqual(len(report['errors']), 2, report)
            for err in report['errors']:
                self.assertIn('existing candidate ref; kept', err)
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(root_fd)

    def test_empty_manifest_crash_with_creating_marker_is_pruned_when_stale(self):
        (self.host / 'README.md').write_text('fixture')
        head = self.commit()
        sessions = self.sessions_root()
        host_id = 'a' * 64
        week = 7 * 24 * 3600
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            # Crash after materialize (refs/heads/candidate exists) with 0-byte session.json and .creating still present.
            crashed = bridge.create(root_fd, str(self.root), host_id, head, 'sha1', self.pack(head))
            crashed_dir = sessions / crashed['session']
            (crashed_dir / 'session.json').write_bytes(b'')
            (crashed_dir / 'session.json').chmod(0o600)
            (crashed_dir / bridge.CREATING_NAME).write_bytes(b'')
            (crashed_dir / bridge.CREATING_NAME).chmod(0o600)
            self.age(crashed_dir / 'session.json', week)
            self.age(crashed_dir / bridge.CREATING_NAME, week)
            self.age(crashed_dir, week)

            # Crash before materialize (no refs/heads/candidate) with 0-byte session.json and no .creating.
            empty_orphan = '7' * 32
            orphan_dir = sessions / empty_orphan
            orphan_dir.mkdir(mode=0o700)
            (orphan_dir / 'session.json').write_bytes(b'')
            (orphan_dir / 'session.json').chmod(0o600)
            self.age(orphan_dir / 'session.json', week)
            self.age(orphan_dir, week)

            report = bridge.prune(root_fd)
            self.assertEqual(report['pruned'], 2, report)
            self.assertEqual(report['errors'], [], report)
            self.assertFalse(crashed_dir.exists())
            self.assertFalse(orphan_dir.exists())
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(root_fd)

    def test_symlinked_manifest_and_lock_are_rejected_and_kept_fail_closed(self):
        sessions = self.sessions_root()
        week = 7 * 24 * 3600
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            # Symlinked session.json
            sym_manifest = '8' * 32
            d1 = sessions / sym_manifest
            d1.mkdir(mode=0o700)
            target = self.root / 'real-manifest.json'
            target.write_text(json.dumps(dict(schema=1, session=sym_manifest, preview=True)))
            target.chmod(0o600)
            os.symlink(target, d1 / 'session.json')
            self.age(d1, week)

            # Symlinked .lock on an otherwise stale preview
            sym_lock = '9' * 32
            d2 = sessions / sym_lock
            d2.mkdir(mode=0o700)
            (d2 / 'session.json').write_text(json.dumps(dict(schema=1, session=sym_lock, preview=True)))
            (d2 / 'session.json').chmod(0o600)
            lock_target = self.root / 'real-lock'
            lock_target.write_bytes(b'')
            lock_target.chmod(0o600)
            os.symlink(lock_target, d2 / bridge.LOCK_NAME)
            self.age(d2 / 'session.json', week)
            self.age(d2, week)

            report = bridge.prune(root_fd)
            self.assertEqual(report['pruned'], 0, report)
            self.assertTrue(d1.exists())
            self.assertTrue(d2.exists())
            self.assertEqual(len(report['errors']), 2, report)
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(root_fd)

    def test_identity_change_and_partial_rmtree_failure_are_reported_safely(self):
        sessions = self.sessions_root()
        week = 7 * 24 * 3600
        root_fd = os.open(sessions, bridge.DIRECTORY_FLAGS)
        previous_cwd = os.open('.', bridge.DIRECTORY_FLAGS)
        try:
            # 1. Identity change between open and rmtree must refuse removal and report kept.
            swapped = 'a' * 31 + '1'
            swapped_dir = sessions / swapped
            swapped_dir.mkdir(mode=0o700)
            self.age(swapped_dir, week)
            real_stat = os.stat
            calls = [0]

            def swapping_stat(path, *args, **kwargs):
                res = real_stat(path, *args, **kwargs)
                if path == swapped:
                    calls[0] += 1
                    if calls[0] == 2:
                        # Simulate directory replaced with a different inode before rmtree.
                        return os.stat_result((res.st_mode, res.st_ino + 1, res.st_dev,
                                               res.st_nlink, res.st_uid, res.st_gid,
                                               res.st_size, res.st_atime, res.st_mtime, res.st_ctime))
                return res

            with mock.patch.object(bridge.os, 'stat', side_effect=swapping_stat):
                report = bridge.prune(root_fd)
            self.assertEqual(report['pruned'], 0, report)
            self.assertTrue(swapped_dir.exists())
            self.assertEqual(len(report['errors']), 1, report)
            self.assertIn('session identity changed; kept', report['errors'][0])

            # 2. Mid-way shutil.rmtree failure must report remove failed (not claimed kept).
            with mock.patch.object(bridge.shutil, 'rmtree', side_effect=PermissionError('busy')):
                report = bridge.prune(root_fd)
            self.assertEqual(report['pruned'], 0, report)
            self.assertEqual(len(report['errors']), 1, report)
            self.assertIn('remove failed', report['errors'][0])
            self.assertIn('inspect entry', report['errors'][0])
            self.assertNotIn('; kept', report['errors'][0])
        finally:
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
            os.close(root_fd)


if __name__ == '__main__':
    unittest.main()
