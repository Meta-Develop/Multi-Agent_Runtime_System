from contextlib import nullcontext, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


SCRIPT_PATH = Path(__file__).resolve().parents[1] / 'macos' / 'mars-macos-run.py'
SPEC = importlib.util.spec_from_file_location('mars_macos_run', SCRIPT_PATH)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


CLEAN_REV = 'a' * 40
OTHER_REV = 'b' * 40
CLEAN_VERSION = (
    'mars 0.3.0\n'
    'package_version=0.3.0\n'
    f'source_revision={CLEAN_REV}\n'
    'source_state=clean\n'
)
OTHER_VERSION = (
    'mars 0.3.0\n'
    'package_version=0.3.0\n'
    f'source_revision={OTHER_REV}\n'
    'source_state=clean\n'
)
ROOT_HELP = (
    'Usage: mars [COMMAND]\n\n'
    'Commands:\n'
    '  run             Execute a supervisor plan\n'
    '  plan            Normalize a plan\n'
    '  status          Inspect a run\n'
    '  collect         Collect run output\n'
    '  doctor          Check host prerequisites\n'
    '  machine-global  Machine-global claims\n'
    '  worktree        Manage worktrees\n'
    '  sync            Manage sync claims\n'
    '  repo            Inspect repository\n'
)


class FakeResult:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class MarsMacosRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lock_dir = self.tmp.name
        self.machine_id = 'abcdef0123456789abcdef0123456789'
        self._write_record()

    def _write_record(self, vm='mars-linux', created_by='mars-macos-setup',
                      provider='lima', name='mars-linux', machine_id=None):
        mid = self.machine_id if machine_id is None else machine_id
        path = MOD.vm_record_path(self.lock_dir, vm)
        with open(path, 'w', encoding='utf-8') as stream:
            stream.write(
                f'created_by={created_by}\n'
                'created_at=2026-12-18T00:00:00Z\n'
                f'provider={provider}\n'
                f'name={name}\n'
                f'machine_id={mid}\n'
            )
        return path

    def tearDown(self):
        self.tmp.cleanup()

    def _run_cli(self, argv, runner=None, env=None, lock_manager=None):
        out = io.StringIO()
        err = io.StringIO()
        if lock_manager is None and fcntl is None:
            lock_manager = lambda *_a, **_kw: nullcontext()
        rc = MOD.main(
            argv,
            run=runner,
            lock_manager=lock_manager,
            env={} if env is None else env,
            stdout=out,
            stderr=err,
        )
        return rc, out.getvalue(), err.getvalue()

    def test_auto_config_is_offline_and_rejects_ambiguous_authority(self):
        prefix = ['--repo', '/home/user/repo', '--auto-config', '--plan', '--']
        for command in (['run'], ['supervise', 'run'], ['re-audit'], ['supervise', 're-audit']):
            rc, out, err = self._run_cli(prefix + command + ['--', 'plan.json'], runner=self.fail)
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)['argv'][-6:], [
                '--machine-global-config', '/<guest-home>/mars-config/machine-global.json',
                '--machine-global-runtime-root-id', 'runtime', '--', 'plan.json'])
        for flag in ('--machine-global-config=/home/user/config', '--machine-global-runtime-root-id',
                     '--default-machine-global'):
            rc, _, err = self._run_cli(prefix + ['run', flag], runner=self.fail)
            self.assertEqual(rc, 1)
            self.assertIn('--auto-config conflicts', err)
        for command in (['run', '--help'], ['run', '--dry-run', 'plan.json'], ['status']):
            rc, out, err = self._run_cli(prefix + command, runner=self.fail)
            self.assertEqual(rc, 0, err)
            self.assertNotIn('--machine-global-config', json.loads(out)['argv'])

    def test_auto_config_checks_guest_path_and_runtime_before_launch(self):
        config = '/srv/guest/mars-config/machine-global.json'
        checked = []

        def runner(argv, **_kwargs):
            if argv == ['limactl', 'list', '-q']:
                return FakeResult(0, 'mars-linux\n')
            if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                return FakeResult(0, self.machine_id + '\n')
            if MOD.GUEST_ISOLATION_PROBE in argv:
                return FakeResult(0, 'ok\n')
            if MOD.GUEST_HOME_PROBE in argv:
                return FakeResult(0, '/srv/guest\n')
            if argv[-1] == '--version':
                return FakeResult(0, CLEAN_VERSION)
            if argv[-1] == '--help':
                return FakeResult(0, ROOT_HELP)
            if MOD.GUEST_PATH_MOUNT_PROBE in argv:
                paths = argv[argv.index('-c') + 2:]
                self.assertIn(config, paths)
                checked.append('paths')
                return FakeResult(0, json.dumps([
                    {'input': path, 'resolved': path, 'fstype': 'ext4', 'target': '/'}
                    for path in paths]))
            if MOD.GUEST_RUNTIME_IDENTITY_VERIFY in argv:
                self.assertEqual(argv[-2:], [config, 'runtime'])
                checked.append('identity')
                return FakeResult(1, '', 'identity changed')
            self.fail(argv)

        rc, _, err = self._run_cli([
            '--repo', '/home/user/repo', '--lock-dir', self.lock_dir,
            '--guest-mars', '/usr/local/bin/mars', '--auto-config', '--execute', '--',
            'run', 'plan.json'], runner=runner)
        self.assertEqual(rc, 1)
        self.assertIn('runtime identity verification failed', err)
        self.assertEqual(checked, ['paths', 'identity'])

    def test_plan_is_offline_and_uses_explicit_workdir_and_scope(self):
        called = []

        def fail_runner(*_a, **_kw):
            called.append(True)
            raise AssertionError('plan must not run subprocesses')

        rc, out, err = self._run_cli([
            '--vm', 'mars-linux',
            '--repo', '/home/user/repo',
            '--state-dir', '/home/user/state',
            '--plan', '--',
            'run', '--repo', '.', '--runtime', 'fake',
            '--machine-global-config', '/home/user/cfg/machine-global.json',
            '--machine-global-runtime-root-id', 'runtime',
        ], runner=fail_runner)
        self.assertEqual(rc, 0, err)
        self.assertEqual(called, [])
        doc = json.loads(out)
        self.assertEqual(doc['mode'], 'plan')
        self.assertEqual(doc['argv'][:6],
                         ['limactl', 'shell', '--workdir', '/home/user/repo', 'mars-linux', '--'])
        self.assertIn('systemd-run --user --scope --collect --expand-environment=no --unit="$unit"', doc['argv'][8])
        self.assertIn('unset MARS_CAM_AUTHORITY_SOCKET CODEX_HOME MARS_SUPERVISE_WORKTREE_ROOT',
                      doc['argv'][8])
        self.assertTrue(doc['scope_unit'].startswith('mars-macos-run-'))

    def test_doctor_uses_delegated_scope_with_expand_environment_no(self):
        rc, out, err = self._run_cli([
            '--vm', 'mars-linux',
            '--repo', '/home/user/repo',
            '--plan', '--',
            'doctor', '--repo', '.', '--json',
        ])
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertTrue(doc['scope_unit'].startswith('mars-macos-doctor-'))
        self.assertIn('systemd-run --user --scope --collect --expand-environment=no --unit="$unit"', doc['argv'][8])

        dispatched = []
        publication = None

        def fake_run(argv, capture=False, timeout=None, input_data=None):
            if argv == ['limactl', 'list', '-q']:
                return FakeResult(0, 'mars-linux\n')
            if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                return FakeResult(0, self.machine_id + '\n')
            if '/bin/sh' in argv and 'SSH_AUTH_SOCK' in argv[-1]:
                return FakeResult(0, 'ok\n')
            if '/usr/bin/python3' in argv and 'find_mars' in argv[-2]:
                return FakeResult(0, '/usr/local/bin/mars\n')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            if '/usr/bin/python3' in argv and 'findmnt' in argv[argv.index('-c') + 1]:
                paths = argv[argv.index('-c') + 2:]
                return FakeResult(0, json.dumps([
                    {'input': p, 'resolved': p, 'fstype': 'ext4', 'target': '/'}
                    for p in paths
                ]))
            if MOD.GUEST_WORKER_RUST_PROBE in argv:
                self.assertEqual(argv[-4:], ['/opt/rust/bin', 'MARS_WORKER_PATH_APPEND',
                                             'MARS_WORKER_READ_ONLY_ROOTS', 'MARS_WORKER_CARGO_HOME'])
                return publication
            dispatched.append(argv)
            return FakeResult(0, '')

        for name, probe, configured, expected in (
            ('absent', [False, '', '', ''], {}, []),
            ('safe', [True, '', '', ''], {}, [
                'MARS_WORKER_PATH_APPEND=/opt/rust/bin', 'MARS_WORKER_READ_ONLY_ROOTS=/opt/rust',
            ]),
            ('merged', [True, '/opt/guest/bin:/opt/rust/bin', '/opt/guest', ''], {
                'MARS_WORKER_PATH_APPEND': '/opt/host/bin:/opt/rust/bin:/opt/host/bin',
            }, [
                'MARS_WORKER_PATH_APPEND=/opt/guest/bin:/opt/rust/bin:/opt/host/bin',
                'MARS_WORKER_READ_ONLY_ROOTS=/opt/guest:/opt/rust',
            ]),
            ('explicit without Rust', [False, '/opt/guest/bin', '', ''], {
                'MARS_WORKER_PATH_APPEND': '/opt/host/bin',
            }, ['MARS_WORKER_PATH_APPEND=/opt/guest/bin:/opt/host/bin']),
            ('auto Cargo', [True, '', '', '/opt/rust/cargo'], {}, [
                'MARS_WORKER_PATH_APPEND=/opt/rust/bin', 'MARS_WORKER_READ_ONLY_ROOTS=/opt/rust',
                'MARS_WORKER_CARGO_HOME=/opt/rust/cargo',
            ]),
            ('Cargo only', [False, '', '', '/opt/rust/cargo'], {}, [
                'MARS_WORKER_READ_ONLY_ROOTS=/opt/rust', 'MARS_WORKER_CARGO_HOME=/opt/rust/cargo',
            ]),
            ('override', [True, '', '', '/opt/rust/cargo'], {
                'MARS_WORKER_CARGO_HOME': '/opt/private/cache',
            }, [
                'MARS_WORKER_PATH_APPEND=/opt/rust/bin', 'MARS_WORKER_READ_ONLY_ROOTS=/opt/rust',
                'MARS_WORKER_CARGO_HOME=/opt/private/cache',
            ]),
            ('explicit empty', [False, '', '', '/opt/rust/cargo'], {
                'MARS_WORKER_CARGO_HOME': '',
            }, ['MARS_WORKER_CARGO_HOME=']),
            ('unsafe', None, {}, None),
        ):
            with self.subTest(publication=name):
                dispatched.clear()
                publication = (FakeResult(0, json.dumps(probe)) if probe is not None else
                               FakeResult(1, stderr='unsafe guest Rust tool directory: /opt/rust/bin'))
                rc, _out, err = self._run_cli([
                    '--repo', '/home/user/repo',
                    '--lock-dir', self.lock_dir,
                    '--execute', '--', 'doctor', '--repo', '.', '--json',
                ], runner=fake_run, env={'MARS_MANAGED_EXECUTION': '1', **configured})
                if expected is None:
                    self.assertEqual(rc, 1, err)
                    self.assertIn('unsafe guest Rust tool directory: /opt/rust/bin', err)
                    self.assertEqual(dispatched, [])
                    continue
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(dispatched), 1)
                self.assertIn('systemd-run --user --scope --collect --expand-environment=no --unit="$unit"',
                              dispatched[0][8])
                self.assertEqual(dispatched[0][12:],
                                 expected + ['/usr/local/bin/mars', 'doctor', '--repo', '.', '--json'])

    def test_guest_rust_probe_refuses_symlinks_unowned_dirs_and_writable_ancestors(self):
        rust_bin = Path('/opt/rust/bin')
        safe = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        for path, unsafe in (
            (rust_bin, SimpleNamespace(st_uid=0, st_mode=stat.S_IFLNK | 0o777)),
            (rust_bin, SimpleNamespace(st_uid=501, st_mode=stat.S_IFDIR | 0o755)),
            (rust_bin.parent, SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o775)),
        ):
            with self.subTest(path=path, metadata=unsafe):
                output = io.StringIO()
                with patch.object(sys, 'argv', ['probe', str(rust_bin)]), \
                        patch.object(Path, 'lstat', lambda self: unsafe if self == path else safe), \
                        redirect_stdout(output), self.assertRaises(SystemExit) as raised:
                    exec(MOD.GUEST_WORKER_RUST_PROBE, {})
                self.assertEqual(raised.exception.code, f'unsafe guest Rust tool directory: {path}')
                self.assertEqual(output.getvalue(), '')

    def test_guest_cargo_probe_checks_publication_before_forwarding(self):
        home = Path('/opt/rust/cargo')
        config = home / 'config.toml'
        directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        regular = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644)
        link = SimpleNamespace(st_uid=0, st_mode=stat.S_IFLNK | 0o777)
        entries = {path: directory for path in home.parents}

        def probe():
            def metadata(path):
                if path not in entries:
                    raise FileNotFoundError
                return entries[path]

            output = io.StringIO()
            with patch.object(sys, 'argv', ['probe', MOD.GUEST_RUST_BIN, MOD.WORKER_PATH_APPEND,
                                            MOD.WORKER_READ_ONLY_ROOTS, MOD.WORKER_CARGO_HOME]), \
                    patch.object(Path, 'lstat', metadata), patch.dict(os.environ, clear=True), \
                    redirect_stdout(output):
                exec(MOD.GUEST_WORKER_RUST_PROBE, {})
            return json.loads(output.getvalue())

        self.assertEqual(probe(), [False, '', '', ''])
        entries[home] = directory
        with self.assertRaisesRegex(SystemExit, 'missing guest Cargo config'):
            probe()
        entries[config] = regular
        self.assertEqual(probe(), [False, '', '', '/opt/rust/cargo'])
        for path in (home, config):
            mode = entries[path].st_mode
            for invalid in (link, SimpleNamespace(st_uid=501, st_mode=mode),
                            SimpleNamespace(st_uid=0, st_mode=mode | 0o022)):
                with self.subTest(path=path, invalid=invalid), patch.dict(entries, {path: invalid}), \
                        self.assertRaisesRegex(SystemExit, 'unsafe guest Cargo'):
                    probe()
        for name in ('credentials', 'credentials.toml', '.credentials', '.credentials.toml'):
            with self.subTest(name=name), patch.dict(entries, {home / name: link}), \
                    self.assertRaisesRegex(SystemExit, 'unsafe guest Cargo credential'):
                probe()
        with self.assertRaisesRegex(MOD.Refusal, 'unsafe guest Cargo'):
            MOD.guest_worker_settings('mars-linux', lambda *_a, **_kw: FakeResult(
                1, stderr='unsafe guest Cargo config'), {})

    def test_worker_path_merge_preserves_refusal_of_empty_path_entries(self):
        with self.assertRaisesRegex(MOD.Refusal, 'MARS_WORKER_PATH_APPEND contains an empty path entry'):
            MOD.guest_worker_settings('mars-linux', lambda *_a, **_kw: FakeResult(0, '[false, "", "", ""]'),
                                      {'MARS_WORKER_PATH_APPEND': ':'})

    def test_worker_resource_limits_are_validated_and_forwarded(self):
        probe_runner = lambda *_a, **_kw: FakeResult(0, '[false, "", "", ""]')

        # Unset and empty values are omitted cleanly.
        self.assertEqual(MOD.guest_worker_settings('mars-linux', probe_runner, {}), [])
        self.assertEqual(
            MOD.guest_worker_settings(
                'mars-linux',
                probe_runner,
                {'MARS_WORKER_MEMORY_MAX_BYTES': '', 'MARS_WORKER_TASKS_MAX': ''},
            ),
            [],
        )

        # Valid boundary and mid-range values are forwarded.
        for mem_val, tasks_val, expected in (
            ('16777216', None, ['MARS_WORKER_MEMORY_MAX_BYTES=16777216']),
            ('4294967296', None, ['MARS_WORKER_MEMORY_MAX_BYTES=4294967296']),
            ('17179869184', None, ['MARS_WORKER_MEMORY_MAX_BYTES=17179869184']),
            (None, '1', ['MARS_WORKER_TASKS_MAX=1']),
            (None, '512', ['MARS_WORKER_TASKS_MAX=512']),
            (None, '4096', ['MARS_WORKER_TASKS_MAX=4096']),
            (
                '8589934592',
                '1024',
                ['MARS_WORKER_MEMORY_MAX_BYTES=8589934592', 'MARS_WORKER_TASKS_MAX=1024'],
            ),
        ):
            env = {}
            if mem_val is not None:
                env['MARS_WORKER_MEMORY_MAX_BYTES'] = mem_val
            if tasks_val is not None:
                env['MARS_WORKER_TASKS_MAX'] = tasks_val
            with self.subTest(env=env):
                self.assertEqual(MOD.guest_worker_settings('mars-linux', probe_runner, env), expected)

        # SCOPE_SCRIPT allows exporting both validated resource-limit variables.
        self.assertIn('MARS_WORKER_MEMORY_MAX_BYTES=*', MOD.SCOPE_SCRIPT)
        self.assertIn('MARS_WORKER_TASKS_MAX=*', MOD.SCOPE_SCRIPT)

        # Malformed and out-of-range values fail closed with Refusal.
        for key, bad_values in (
            (
                'MARS_WORKER_MEMORY_MAX_BYTES',
                (
                    '0',
                    '16777215',
                    '17179869185',
                    '-16777216',
                    '+16777216',
                    ' 16777216',
                    '16777216 ',
                    '16_777_216',
                    '4G',
                    '0x1000000',
                    '16777216;id',
                    '\u0661\u0666\u0667\u0667\u0667\u0662\u0661\u0666',
                    '\u00b2' * 8,
                    '9' * 5000,
                ),
            ),
            (
                'MARS_WORKER_TASKS_MAX',
                (
                    '0',
                    '4097',
                    '-1',
                    '+1',
                    ' 64',
                    '64 ',
                    '1_024',
                    'abc',
                    '0x10',
                    '64$(id)',
                    '\u0665',
                    '\u00b2',
                    '9' * 5000,
                ),
            ),
        ):
            for bad in bad_values:
                with self.subTest(key=key, bad=bad):
                    with self.assertRaisesRegex(MOD.Refusal, key):
                        MOD.guest_worker_settings('mars-linux', probe_runner, {key: bad})

    def test_executable_run_and_reaudit_require_machine_global_and_delegated_scope(self):
        # run --literal-goal (including option-shaped `--help`) without machine-global options must fail closed
        for bad_cmd in (
            ['run', '--literal-goal', 'ship it'],
            ['run', '--literal-goal', '--help', '--runtime', 'fake'],
            ['run', '--literal-goal', '--machine-global-config=/home/u/checked.json',
             '--machine-global-runtime-root-id', 'runtime', '--runtime', 'fake'],
            ['supervise', 're-audit', 'run-1', 'a1', '--runtime', 'fake'],
        ):
            rc, _out, err = self._run_cli(['--repo', '/home/user/repo', '--plan', '--'] + bad_cmd)
            self.assertEqual(rc, 1, f'expected refusal for {bad_cmd}')
            self.assertIn('require explicit --machine-global-config', err)

        # All non-help commands (including inbox, consult, review, merge, and resume) get a delegated scope
        for scoped_cmd in (
            ['resume', 'run-1', '--repo', '.'],
            ['supervise', 'resume', 'run-1', '--repo', '.'],
            ['inbox', 'run', '--repo', '.'],
            ['inbox', 'watch', '--repo', '.'],
            ['inbox', 'intake', '--repo', '.'],
            ['inbox', 'workspace', 'run', '--config', '/home/user/ws.json'],
            ['inbox', 'workspace', 'watch', '--config', '/home/user/ws.json'],
            ['consult', 'ask', '--repo', '.', 'check design'],
            ['review', 'pr', '--repo', '.', '--reviewer-program', '/usr/bin/true'],
            ['merge', 'arbitrate', '--repo', '.'],
        ):
            rc, out, err = self._run_cli(['--repo', '/home/user/repo', '--plan', '--'] + scoped_cmd)
            self.assertEqual(rc, 0, f'failed for {scoped_cmd}: {err}')
            doc = json.loads(out)
            self.assertTrue(doc['scope_unit'].startswith('mars-macos-run-'),
                            f'expected delegated scope for {scoped_cmd}')

        # supervise re-audit WITH machine-global options gets delegated scope and verifies hidden subcommands
        rc, out, err = self._run_cli([
            '--repo', '/home/user/repo', '--plan', '--',
            'supervise', 're-audit', 'run-1', 'a1', '--runtime', 'fake',
            '--machine-global-config', '/home/user/cfg/mg.json',
            '--machine-global-runtime-root-id', 'runtime',
        ])
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertTrue(doc['scope_unit'].startswith('mars-macos-run-'))
        self.assertIn('--expand-environment=no', doc['argv'][8])

        # check_guest_command verifies hidden Rust commands via `<cmd> --help` rather than root `--help`
        seen = []

        def hidden_help_run(argv, capture=False, timeout=None, input_data=None):
            seen.append(argv[-2:])
            return FakeResult(0, 'Usage: mars <COMMAND>\n')

        for hidden_cmd in ('supervise', 'orchestrate', 'agent'):
            MOD.check_guest_command('mars-linux', '/usr/local/bin/mars', hidden_cmd, hidden_help_run)
        self.assertEqual(seen, [['supervise', '--help'], ['orchestrate', '--help'], ['agent', '--help']])

    def test_rejects_macos_share_paths_and_transient_state_dir(self):
        for bad_repo in ('/Users/alice/repo', '/mnt/mac/repo', '/Volumes/Data/repo', '/home/u/../repo'):
            rc, _out, err = self._run_cli(['--repo', bad_repo, '--plan', '--', 'doctor', '--repo', '.'])
            self.assertEqual(rc, 1)
            self.assertIn('error', json.loads(err))

        for bad_state in ('/run/user/501/state', '/tmp/state', '/home/user/repo/sub'):
            rc, _out, _err = self._run_cli([
                '--repo', '/home/user/repo',
                '--state-dir', bad_state,
                '--plan', '--', 'doctor', '--repo', '.',
            ])
            self.assertEqual(rc, 1)

    def test_managed_mode_allowlist_and_strict_option_validation(self):
        repo = '/home/user/repo'
        # Valid low-load commands
        for valid in (
            ['--version'],
            ['--help'],
            ['doctor', '--repo', '.', '--json'],
            ['status', 'run-01', '--repo', '.', '--json'],
            ['status', '--help'],
            ['machine-global', 'status', '--help'],
            ['worktree', 'list', '--repo', '.', '--json'],
            ['sync', 'status', '--repo', '.', '--json'],
        ):
            self.assertTrue(MOD.is_managed_low_load_command(valid, repo), f'should allow {valid}')

        # Refused commands and invalid option shapes
        for refused in (
            ['run', '--repo', '.', '--runtime', 'fake'],
            ['resume', 'run-01', '--repo', '.'],
            ['inbox', 'run', '--repo', '.'],
            ['autopilot', 'status'],
            ['plan', '--from-goal', 'goal.md'],
            ['repo', 'map', '--repo', '.'],
            ['repo', 'map', '--semantic', '--repo', '.'],
            ['status', '--repo', '.', '--json'],  # missing positional run_id
            ['status', 'run-01', 'extra-pos', '--repo', '.'],  # extra positional
            ['machine-global', 'status', '--json'],  # missing required --config
            ['machine-global', 'status', '--config', '/home/user/cfg/mg.json', '--json'],  # acquires lock file
            ['machine-global', 'status', '--config', '/Users/alice/mg.json'],
            ['doctor', '--repo', '.', '--unknown-flag'],
            ['doctor', '--repo', '.', '--repo', '.'],
        ):
            self.assertFalse(MOD.is_managed_low_load_command(refused, repo), f'should refuse {refused}')

    def test_managed_mode_execute_refuses_non_low_load_and_semantic_map(self):
        env = {'MARS_MANAGED_EXECUTION': '1'}
        for cmd in (
            ['run', '--repo', '.', '--runtime', 'fake',
             '--machine-global-config', '/home/user/cfg/mg.json',
             '--machine-global-runtime-root-id', 'runtime'],
            ['repo', 'map', '--semantic', '--repo', '.'],
            ['resume', 'run-1',
             '--machine-global-config', '/home/user/cfg/mg.json',
             '--machine-global-runtime-root-id', 'runtime'],
            ['status', '--repo', '.'],
            ['status', 'run-1', 'run-2'],
        ):
            rc, _out, err = self._run_cli(
                ['--repo', '/home/user/repo', '--lock-dir', self.lock_dir, '--execute', '--'] + cmd,
                runner=lambda *a, **kw: FakeResult(0),
                env=env,
            )
            self.assertEqual(rc, 1, f'expected refusal for {cmd}')
            self.assertIn('Managed execution mode refuses', err)

    def test_managed_mode_verifies_binary_and_help_before_dispatch(self):
        # Older binary missing 'status' in --help must be refused before dispatch
        dispatched = []

        def fake_run(argv, capture=False, timeout=None, input_data=None):
            if argv == ['limactl', 'list', '-q']:
                return FakeResult(0, 'mars-linux\n')
            if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                return FakeResult(0, self.machine_id + '\n')
            if '/bin/sh' in argv and 'SSH_AUTH_SOCK' in argv[-1]:
                return FakeResult(0, 'ok\n')
            if '/usr/bin/python3' in argv and 'find_mars' in argv[-2]:
                return FakeResult(0, '/usr/local/bin/mars\n')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, 'Usage: mars\n\nCommands:\n  doctor  Check host\n')
            dispatched.append(argv)
            return FakeResult(0, '')

        rc, _out, err = self._run_cli(
            ['--repo', '/home/user/repo', '--lock-dir', self.lock_dir,
             '--execute', '--', 'status', 'run-01', '--repo', '.', '--json'],
            runner=fake_run,
            env={'MARS_MANAGED_EXECUTION': '1'},
        )
        self.assertEqual(rc, 1)
        self.assertIn('does not advertise status', err)
        self.assertEqual(dispatched, [])

    @unittest.skipIf(fcntl is None, 'POSIX fcntl required')
    def test_read_only_acquires_shared_lock_and_fails_when_exclusive_held(self):
        lock_file = MOD.vm_lock_path(self.lock_dir, 'mars-linux')
        fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rc, _out, err = self._run_cli(
                ['--repo', '/home/user/repo', '--lock-dir', self.lock_dir,
                 '--execute', '--', 'doctor', '--repo', '.', '--json'],
                runner=lambda *a, **kw: FakeResult(0, 'ok\n'),
                env={'MARS_MANAGED_EXECUTION': '1'},
            )
            self.assertEqual(rc, 1)
            self.assertIn('shared VM lock', err)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def test_heavy_execute_checks_mounts_separation_two_managers_and_active_marker(self):
        calls = []
        identity_checks = []

        def fake_run(argv, capture=False, timeout=None, input_data=None):
            calls.append(argv)
            if argv == ['limactl', 'list', '-q']:
                return FakeResult(0, 'mars-linux\n')
            if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                return FakeResult(0, self.machine_id + '\n')
            if '/bin/sh' in argv and 'SSH_AUTH_SOCK' in argv[-1]:
                return FakeResult(0, 'ok\n')
            if '/usr/bin/python3' in argv and 'find_mars' in argv[-2]:
                return FakeResult(0, '/usr/local/bin/mars\n')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            if '/usr/bin/python3' in argv and 'findmnt' in argv[argv.index('-c') + 1]:
                paths = argv[argv.index('-c') + 2:]
                return FakeResult(0, json.dumps([
                    {'input': p, 'resolved': p, 'fstype': 'ext4', 'target': '/'}
                    for p in paths
                ]))
            if '/usr/bin/python3' in argv and 'machine-global-runtime-identity.json' in argv[argv.index('-c') + 1]:
                identity_checks.append(argv[argv.index('-c') + 2:])
                return FakeResult(0, 'ok\n')
            if '/usr/bin/systemctl' in argv:
                self.assertIn('--all', argv)
                self.assertIn('--no-legend', argv)
                self.assertIn('--no-pager', argv)
                self.assertIn('--plain', argv)
                self.assertIn('mars-macos-*', argv)
                self.assertIn('mars-process-*', argv)
                return FakeResult(0, '')
            if MOD.GUEST_WORKER_RUST_PROBE in argv:
                return FakeResult(0, '[true, "", "", ""]')
            # Actual mars run invocation
            self.assertTrue(os.path.exists(MOD.vm_active_path(self.lock_dir, 'mars-linux')))
            self.assertIn('MARS_WORKER_PATH_APPEND=/opt/rust/bin', argv)
            self.assertIn('MARS_WORKER_READ_ONLY_ROOTS=/opt/rust', argv)
            return FakeResult(0, '')

        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--state-dir', '/home/user/state',
            '--lock-dir', self.lock_dir,
            '--execute', '--',
            'run', '--repo', '.', '--runtime', 'fake',
            '--machine-global-config', '/home/user/cfg/mg.json',
            '--machine-global-runtime-root-id', 'runtime',
        ], runner=fake_run)
        self.assertEqual(rc, 0, err)
        self.assertEqual(identity_checks, [['/home/user/cfg/mg.json', 'runtime']])
        self.assertFalse(os.path.exists(MOD.vm_active_path(self.lock_dir, 'mars-linux')))
        # Every limactl shell call used explicit --workdir
        for argv in calls:
            if argv[0] == 'limactl' and argv != ['limactl', 'list', '-q']:
                self.assertEqual(argv[1:3], ['shell', '--workdir'])

    def test_heavy_execute_refuses_runtime_identity_mismatch_and_verifies_sidecar_locally(self):
        dispatched = []

        def failing_identity_run(argv, capture=False, timeout=None, input_data=None):
            if argv == ['limactl', 'list', '-q']:
                return FakeResult(0, 'mars-linux\n')
            if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                return FakeResult(0, self.machine_id + '\n')
            if '/bin/sh' in argv and 'SSH_AUTH_SOCK' in argv[-1]:
                return FakeResult(0, 'ok\n')
            if '/usr/bin/python3' in argv and 'find_mars' in argv[-2]:
                return FakeResult(0, '/usr/local/bin/mars\n')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            if '/usr/bin/python3' in argv and 'findmnt' in argv[argv.index('-c') + 1]:
                paths = argv[argv.index('-c') + 2:]
                return FakeResult(0, json.dumps([
                    {'input': p, 'resolved': p, 'fstype': 'ext4', 'target': '/'}
                    for p in paths
                ]))
            if '/usr/bin/python3' in argv and 'machine-global-runtime-identity.json' in argv[argv.index('-c') + 1]:
                return FakeResult(4, '', 'declared runtime root identity changed (reboot or replacement)\n')
            dispatched.append(argv)
            return FakeResult(0, '')

        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--state-dir', '/home/user/state',
            '--lock-dir', self.lock_dir,
            '--execute', '--',
            'run', '--repo', '.', '--runtime', 'fake',
            '--machine-global-config', '/home/user/cfg/mg.json',
            '--machine-global-runtime-root-id', 'runtime',
        ], runner=failing_identity_run)
        self.assertEqual(rc, 1)
        self.assertIn('runtime identity verification failed', err)
        self.assertEqual(dispatched, [])

        # `run help`, `supervise run help`, `supervise re-audit help a1`, and `resume`/`supervise resume help`
        # treat `help` as positional plan/run-id, never as help
        for pos_run in (
            ['run', 'help'],
            ['supervise', 'run', 'help'],
            ['supervise', 're-audit', 'help', 'a1'],
        ):
            rc, _out, err = self._run_cli(['--repo', '/home/user/repo', '--plan', '--'] + pos_run)
            self.assertEqual(rc, 1, f'expected machine-global refusal for {pos_run}')
            self.assertIn('require explicit --machine-global-config', err)
        for pos_resume in (['resume', 'help'], ['supervise', 'resume', 'help']):
            rc, out, err = self._run_cli(['--repo', '/home/user/repo', '--plan', '--'] + pos_resume)
            self.assertEqual(rc, 0, err)
            self.assertTrue(json.loads(out)['scope_unit'].startswith('mars-macos-run-'))

        # Nested machine-global help forms and worktree gc/lifecycle with --machine-global-config succeed
        for valid_cmd in (
            ['machine-global', 'retention', 'quarantine', '--help'],
            ['machine-global', 'retention', 'restore', '-h'],
            ['machine-global', 'help', 'status'],
            ['machine-global', 'retention', 'help', 'restore'],
            ['worktree', 'gc', '--repo', '.', '--machine-global-config', '/home/user/cfg/mg.json',
             '--machine-global-worktree-root-id', 'wt', '--machine-global-correlation', 'c1'],
        ):
            rc, _out, err = self._run_cli(['--repo', '/home/user/repo', '--plan', '--'] + valid_cmd)
            self.assertEqual(rc, 0, f'expected success for {valid_cmd}: {err}')

        # Plan JSON redacts retention purge bearer tokens AND positional `machine-global release` bearer tokens
        for token_args in (['--token', 'secret-tok-1'], ['--token=secret-tok-2']):
            rc, out, err = self._run_cli([
                '--repo', '/home/user/repo', '--plan', '--',
                'machine-global', 'retention', 'purge',
                '--config', '/home/user/cfg/mg.json',
            ] + token_args)
            self.assertEqual(rc, 0, err)
            self.assertNotIn('secret-tok-', out)
            self.assertIn('<redacted>', out)
        for release_cmd in (
            ['machine-global', 'release', 'worker', 'secret-release-tok-1', '--config', '/home/user/cfg/mg.json'],
            ['machine-global', 'release', 'worker', '--json', 'secret-release-tok-2', '--config', '/home/user/cfg/mg.json'],
            ['machine-global', 'release', '-', 'secret-release-tok-3', '--config', '/home/user/cfg/mg.json'],
            ['machine-global', 'release', '--config', '/home/user/cfg/mg.json', '--', '-worker', 'secret-release-tok-4'],
        ):
            rc, out, err = self._run_cli(['--repo', '/home/user/repo', '--plan', '--'] + release_cmd)
            self.assertEqual(rc, 0, err)
            self.assertNotIn('secret-release-tok-', out)
            self.assertIn('<redacted>', out)

        # `machine-global claim` missing --config, missing --root-id, or using transient /run config must fail closed
        for bad_mg in (
            ['machine-global', 'claim', 'worker', '--root-id', 'runtime', '--path', 'foo'],
            ['machine-global', 'claim', 'worker', '--config', '/home/user/cfg/mg.json', '--path', 'foo'],
            ['machine-global', 'claim', 'worker', '--config', '/run/user/501/mg.json', '--root-id', 'runtime', '--path', 'foo'],
        ):
            rc, _out, err = self._run_cli(['--repo', '/home/user/repo', '--plan', '--'] + bad_mg)
            self.assertEqual(rc, 1, f'expected refusal for {bad_mg}')

        # `machine-global claim --config ... --root-id runtime` must also verify runtime identity before dispatch
        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--lock-dir', self.lock_dir,
            '--execute', '--',
            'machine-global', 'claim', '--config', '/home/user/cfg/mg.json',
            '--root-id', 'runtime', '--path', 'foo',
        ], runner=failing_identity_run)
        self.assertEqual(rc, 1)
        self.assertIn('runtime identity verification failed', err)
        self.assertEqual(dispatched, [])

        # Exercise GUEST_RUNTIME_IDENTITY_VERIFY directly with patched boot_id
        import subprocess
        real_tmp = os.path.realpath(self.lock_dir)
        cfg_dir = os.path.join(real_tmp, 'cfg')
        rt_root = os.path.join(real_tmp, 'rt')
        os.makedirs(cfg_dir, mode=0o700)
        os.makedirs(rt_root, mode=0o700)
        cfg_path = os.path.join(cfg_dir, 'machine-global.json')
        id_path = os.path.join(cfg_dir, 'machine-global-runtime-identity.json')
        fake_boot = os.path.join(real_tmp, 'boot_id')
        with open(fake_boot, 'w', encoding='utf-8') as stream:
            stream.write('boot-uuid-1\n')
        rt_stat = os.lstat(rt_root)
        with open(cfg_path, 'w', encoding='utf-8') as stream:
            json.dump({'version': 1, 'state_root': os.path.join(real_tmp, 'state'),
                       'roots': [{'id': 'runtime', 'path': rt_root,
                                  'protected_paths': [], 'quarantine_grace_seconds': 300}]}, stream)
        with open(id_path, 'w', encoding='utf-8') as stream:
            json.dump({'schema': 1, 'boot_id': 'boot-uuid-1', 'canonical_path': rt_root,
                       'device': rt_stat.st_dev, 'inode': rt_stat.st_ino}, stream)

        script = MOD.GUEST_RUNTIME_IDENTITY_VERIFY.replace("'/proc/sys/kernel/random/boot_id'", repr(fake_boot))
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, 'runtime'],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), 'ok')

        # Rebooted boot_id fails closed
        with open(fake_boot, 'w', encoding='utf-8') as stream:
            stream.write('boot-uuid-2\n')
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, 'runtime'],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('identity changed', res.stderr)

        # Replaced runtime root (keep old inode allocated via rename) fails closed
        with open(fake_boot, 'w', encoding='utf-8') as stream:
            stream.write('boot-uuid-1\n')
        os.rename(rt_root, rt_root + '.old')
        os.makedirs(rt_root, mode=0o700)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, 'runtime'],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('identity changed', res.stderr)

        # Sidecar permissions and schema remain fail-closed before dispatch.
        os.chmod(id_path, 0o620)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, 'runtime'],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('metadata/ownership', res.stderr)
        os.chmod(id_path, 0o600)
        with open(id_path, 'w', encoding='utf-8') as stream:
            json.dump({'schema': True}, stream)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, 'runtime'],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('invalid schema', res.stderr)

        # Missing sidecar fails closed
        os.unlink(id_path)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, 'runtime'],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('sidecar is missing', res.stderr)

    def test_rejects_overlay_and_symlink_alias_overlap_on_execute(self):
        def make_runner(mount_entries):
            def fake_run(argv, capture=False, timeout=None, input_data=None):
                if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                    return FakeResult(0, self.machine_id + '\n')
                if '/bin/sh' in argv and 'SSH_AUTH_SOCK' in argv[-1]:
                    return FakeResult(0, 'ok\n')
                if '/usr/bin/python3' in argv and 'find_mars' in argv[-2]:
                    return FakeResult(0, '/usr/local/bin/mars\n')
                if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                    return FakeResult(0, CLEAN_VERSION)
                if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                    return FakeResult(0, ROOT_HELP)
                if '/usr/bin/python3' in argv and 'findmnt' in argv[argv.index('-c') + 1]:
                    return FakeResult(0, json.dumps(mount_entries))
                return FakeResult(0, '')
            return fake_run

        # Reject overlay fstype
        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--state-dir', '/home/user/state',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'run', '--repo', '.', '--runtime', 'fake',
            '--machine-global-config', '/home/user/cfg/mg.json',
            '--machine-global-runtime-root-id', 'runtime',
        ], runner=make_runner([
            {'input': '/home/user/repo', 'resolved': '/home/user/repo', 'fstype': 'ext4', 'target': '/'},
            {'input': '/home/user/state', 'resolved': '/home/user/state', 'fstype': 'overlay', 'target': '/home/user/state'},
            {'input': '/home/user/cfg/mg.json', 'resolved': '/home/user/cfg/mg.json', 'fstype': 'ext4', 'target': '/'},
        ]))
        self.assertEqual(rc, 1)
        self.assertIn('ext4/xfs/btrfs', err)

        # Reject symlink alias resolving state_dir inside repo
        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--state-dir', '/home/user/state-link',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'run', '--repo', '.', '--runtime', 'fake',
            '--machine-global-config', '/home/user/cfg/mg.json',
            '--machine-global-runtime-root-id', 'runtime',
        ], runner=make_runner([
            {'input': '/home/user/repo', 'resolved': '/home/user/repo', 'fstype': 'ext4', 'target': '/'},
            {'input': '/home/user/state-link', 'resolved': '/home/user/repo/nested', 'fstype': 'ext4', 'target': '/'},
            {'input': '/home/user/cfg/mg.json', 'resolved': '/home/user/cfg/mg.json', 'fstype': 'ext4', 'target': '/'},
        ]))
        self.assertEqual(rc, 1)
        self.assertIn('overlaps', err)

    def test_leftover_system_unit_and_active_marker_block_readmission(self):
        # System manager reports leftover mars-macos-apt or mars-process unit
        def leftover_run(argv, capture=False, timeout=None, input_data=None):
            if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                return FakeResult(0, self.machine_id + '\n')
            if '/bin/sh' in argv and 'SSH_AUTH_SOCK' in argv[-1]:
                return FakeResult(0, 'ok\n')
            if '/usr/bin/python3' in argv and 'find_mars' in argv[-2]:
                return FakeResult(0, '/usr/local/bin/mars\n')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            if '/usr/bin/python3' in argv and 'findmnt' in argv[argv.index('-c') + 1]:
                paths = argv[argv.index('-c') + 2:]
                return FakeResult(0, json.dumps([
                    {'input': p, 'resolved': p, 'fstype': 'ext4', 'target': '/'} for p in paths
                ]))
            if '/usr/bin/python3' in argv and 'machine-global-runtime-identity.json' in argv[argv.index('-c') + 1]:
                return FakeResult(0, 'ok\n')
            if '/usr/bin/systemctl' in argv and '--user' not in argv:
                return FakeResult(0, 'mars-process-99-1.service loaded active running\n')
            return FakeResult(0, '')

        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'run', '--repo', '.', '--runtime', 'fake',
            '--machine-global-config', '/home/user/cfg/mg.json',
            '--machine-global-runtime-root-id', 'runtime',
        ], runner=leftover_run)
        self.assertEqual(rc, 1)
        self.assertIn('Leftover MARS units detected in guest system systemd manager', err)

        # Pre-existing .active marker blocks readmission for BOTH run and doctor
        MOD.create_marker_exclusive(MOD.vm_active_path(self.lock_dir, 'mars-linux'), {'unit': 'old'})
        for cmd in (
            ['run', '--repo', '.', '--runtime', 'fake',
             '--machine-global-config', '/home/user/cfg/mg.json',
             '--machine-global-runtime-root-id', 'runtime'],
            ['doctor', '--repo', '.', '--json'],
        ):
            rc, _out, err = self._run_cli([
                '--repo', '/home/user/repo',
                '--lock-dir', self.lock_dir,
                '--execute', '--',
            ] + cmd, runner=lambda *a, **kw: FakeResult(0, ''))
            self.assertEqual(rc, 1, f'expected .active marker refusal for {cmd}')
            self.assertIn('unresolved active execution marker', err)

    def test_version_parity_mismatch_refused_unless_diagnostic_override(self):
        def mismatch_run(argv, capture=False, timeout=None, input_data=None):
            if MOD.GUEST_WORKER_RUST_PROBE in argv:
                return FakeResult(0, '[false, "", "", ""]')
            if argv == ['/opt/local/mars', '--version']:
                return FakeResult(0, OTHER_VERSION)
            if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                return FakeResult(0, self.machine_id + '\n')
            if '/bin/sh' in argv and 'SSH_AUTH_SOCK' in argv[-1]:
                return FakeResult(0, 'ok\n')
            if '/usr/bin/python3' in argv and 'find_mars' in argv[-2]:
                return FakeResult(0, '/usr/local/bin/mars\n')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            if '/usr/bin/python3' in argv and 'findmnt' in argv[argv.index('-c') + 1]:
                paths = argv[argv.index('-c') + 2:]
                return FakeResult(0, json.dumps([
                    {'input': p, 'resolved': p, 'fstype': 'ext4', 'target': '/'} for p in paths
                ]))
            return FakeResult(0, '')

        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--macos-mars', '/opt/local/mars',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'doctor', '--repo', '.', '--json',
        ], runner=mismatch_run)
        self.assertEqual(rc, 1)
        self.assertIn('versions differ', err)

        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--macos-mars', '/opt/local/mars',
            '--allow-version-mismatch',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'doctor', '--repo', '.', '--json',
        ], runner=mismatch_run)
        self.assertEqual(rc, 0)
        self.assertIn('version_mismatch_allowed', err)

    def test_execute_refuses_runbook_vm_and_mismatched_machine_id(self):
        # Manual qualification runbook VM must be rejected by mars-macos-run.py
        self._write_record(created_by='mars-macos-interim-qualification-runbook')
        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'doctor', '--repo', '.', '--json',
        ], runner=lambda *a, **kw: FakeResult(0, self.machine_id + '\n'))
        self.assertEqual(rc, 1)
        self.assertIn('mars-macos-interim-qualification-runbook', err)

        # Mismatched live machine-id must be rejected
        self._write_record(created_by='mars-macos-setup')
        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'doctor', '--repo', '.', '--json',
        ], runner=lambda *a, **kw: FakeResult(0, '11111111111111111111111111111111\n'))
        self.assertEqual(rc, 1)
        self.assertIn('machine-id', err)

        # All-zero machine-id must be rejected even if record and live match
        self._write_record(created_by='mars-macos-setup', machine_id='0' * 32)
        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'doctor', '--repo', '.', '--json',
        ], runner=lambda *a, **kw: FakeResult(0, '0' * 32 + '\n'))
        self.assertEqual(rc, 1)
        self.assertIn('invalid machine_id', err)

    def test_real_command_helper_handles_text_input_without_stdin_conflict(self):
        res = MOD.command([sys.executable, '-c', 'import sys; sys.stdout.write(sys.stdin.read())'],
                          capture=True, input_data='hello-mars')
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, 'hello-mars')


    def test_default_vm_name_and_legacy_mars_linux_fallback(self):
        # Plan stays offline and defaults to mars-runtime.
        rc, out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--plan', '--', 'doctor', '--repo', '.', '--json',
        ], env={})
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['vm'], 'mars-runtime')

        # Plan honors MARS_LIMA_VM and lets --vm override it.
        rc, out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--plan', '--', 'doctor', '--repo', '.', '--json',
        ], env={'MARS_LIMA_VM': 'mars-linux'})
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['vm'], 'mars-linux')

        rc, out, err = self._run_cli([
            '--vm', 'custom-vm',
            '--repo', '/home/user/repo',
            '--plan', '--', 'doctor', '--repo', '.', '--json',
        ], env={'MARS_LIMA_VM': 'mars-linux'})
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['vm'], 'custom-vm')

        # resolve_vm_name falls back to mars-linux when only mars-linux.vm-record exists.
        self._write_record(vm='mars-linux', name='mars-linux')
        self.assertEqual(MOD.resolve_vm_name(None, {}, lock_dir=self.lock_dir), 'mars-linux')
        # Explicit --vm or MARS_LIMA_VM never falls back.
        self.assertEqual(
            MOD.resolve_vm_name('mars-runtime', {}, lock_dir=self.lock_dir),
            'mars-runtime',
        )
        self.assertEqual(
            MOD.resolve_vm_name(None, {'MARS_LIMA_VM': 'mars-runtime'}, lock_dir=self.lock_dir),
            'mars-runtime',
        )
        # When mars-runtime record also exists, mars-runtime wins over mars-linux.
        self._write_record(vm='mars-runtime', name='mars-runtime')
        self.assertEqual(MOD.resolve_vm_name(None, {}, lock_dir=self.lock_dir), 'mars-runtime')
        self.assertEqual(
            MOD.resolve_vm_name(None, {'MARS_LIMA_VM': 'mars-linux'}, lock_dir=self.lock_dir),
            'mars-linux',
        )

    def test_execute_refuses_unrecorded_mars_runtime_instead_of_falling_back_to_mars_linux(self):
        # setUp writes mars-linux.vm-record, and mars-runtime has no record/markers in lock_dir.
        # When limactl list -q reports an unrecorded mars-runtime alongside mars-linux,
        # resolve_vm_name must select mars-runtime and --execute must fail closed on ownership
        # verification instead of falling back to mars-linux.
        shell_calls = []

        def unrecorded_runtime_runner(argv, **_kwargs):
            if argv == ['limactl', 'list', '-q']:
                return FakeResult(0, 'mars-linux\nmars-runtime\n')
            shell_calls.append(argv)
            return FakeResult(0, self.machine_id + '\n')

        self.assertEqual(
            MOD.resolve_vm_name(None, {}, lock_dir=self.lock_dir, run=unrecorded_runtime_runner),
            'mars-runtime',
        )
        rc, _out, err = self._run_cli([
            '--repo', '/home/user/repo',
            '--lock-dir', self.lock_dir,
            '--execute', '--', 'doctor', '--repo', '.', '--json',
        ], runner=unrecorded_runtime_runner, env={'MARS_MANAGED_EXECUTION': '1'})
        self.assertEqual(rc, 1)
        self.assertIn('mars-runtime.vm-record', err)
        self.assertEqual(shell_calls, [])

        # If limactl list -q fails or raises, do not silently fall back to mars-linux.
        for label, failing_runner in (
            ('nonzero', lambda argv, **_kw: FakeResult(1, '', 'limactl broken')),
            ('oserror', lambda argv, **_kw: (_ for _ in ()).throw(FileNotFoundError('limactl'))),
        ):
            with self.subTest(failure=label):
                self.assertEqual(
                    MOD.resolve_vm_name(None, {}, lock_dir=self.lock_dir, run=failing_runner),
                    'mars-runtime',
                )
                rc, _out, err = self._run_cli([
                    '--repo', '/home/user/repo',
                    '--lock-dir', self.lock_dir,
                    '--execute', '--', 'doctor', '--repo', '.', '--json',
                ], runner=failing_runner, env={'MARS_MANAGED_EXECUTION': '1'})
                self.assertEqual(rc, 1)
                self.assertIn('mars-runtime.vm-record', err)


if __name__ == '__main__':
    unittest.main()
