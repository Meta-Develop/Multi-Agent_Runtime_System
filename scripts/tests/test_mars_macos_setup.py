from contextlib import ExitStack, nullcontext
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT_PATH = Path(__file__).resolve().parents[1] / 'macos' / 'mars-macos-setup.py'
SPEC = importlib.util.spec_from_file_location('mars_macos_setup', SCRIPT_PATH)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


EXPECTED_REV = '1' * 40
STALE_REV = '2' * 40
VALID_TOOLCHAIN_TOML = '[toolchain]\nchannel = "1.94.1"\ncomponents = ["clippy", "rustfmt"]\n'
CLEAN_VERSION_EXPECTED = (
    'mars 0.3.0\n'
    'package_version=0.3.0\n'
    f'source_revision={EXPECTED_REV}\n'
    'source_state=clean\n'
)
CLEAN_VERSION_STALE = (
    'mars 0.3.0\n'
    'package_version=0.3.0\n'
    f'source_revision={STALE_REV}\n'
    'source_state=clean\n'
)
ROOT_HELP = (
    'Usage: mars [COMMAND]\n\n'
    'Commands:\n'
    '  plan     Normalize a plan\n'
    '  run      Execute a supervisor plan\n'
    '  collect  Collect run output\n'
)


class FakeResult:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class MarsMacosSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home_dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _run_cli(self, argv, runner=None, which=None, env=None, lock_manager=None):
        out = io.StringIO()
        err = io.StringIO()
        if lock_manager is None and MOD.fcntl is None:
            lock_manager = lambda *_a, **_kw: nullcontext()
        rc = MOD.main(
            argv,
            run=runner,
            which=which or (lambda name: f'/opt/homebrew/bin/{name}'),
            lock_manager=lock_manager,
            env={'HOME': self.home_dir} if env is None else env,
            stdout=out,
            stderr=err,
        )
        return rc, out.getvalue(), err.getvalue()

    def _write_record(self, vm='mars-linux', created_by='mars-macos-setup',
                      provider='lima', name='mars-linux',
                      machine_id='abcdef0123456789abcdef0123456789'):
        path = MOD.vm_record_path(self.home_dir, vm)
        with open(path, 'w', encoding='utf-8') as stream:
            stream.write(
                f'created_by={created_by}\n'
                'created_at=2026-12-18T00:00:00Z\n'
                f'provider={provider}\n'
                f'name={name}\n'
                f'machine_id={machine_id}\n'
                'NAME STATUS\n'
            )
        return path

    def test_apply_failures_release_only_the_owned_marker_and_allow_retry(self):
        marker = MOD.vm_active_path(self.home_dir, 'mars-linux')
        defaults = {
            'resolve_source_revision_and_toolchain': (EXPECTED_REV, '1.94.1'),
            'list_lima_vms': ['mars-linux'],
            'verify_vm_ownership': {},
            'run_posix_prebootstrap': ('alice', 501, '/home/alice'),
            'ensure_nonroot_linger_and_user_session': None,
            'check_two_manager_clearance': None,
            'install_guest_apt_packages': 'apt.scope',
            'verify_and_create_persistent_dirs': [],
            'verify_or_create_machine_global': {'status': 'reprovisioned_after_reboot'},
            'existing_guest_mars_matches': False,
            'build_and_install_guest_mars': {
                'installed_revision': EXPECTED_REV, 'rustup_bin': '/home/alice/.cargo/bin/rustup',
            },
            'publish_guest_rust_toolchain': None,
        }
        for failing in ('install_guest_apt_packages', 'verify_and_create_persistent_dirs',
                        'verify_or_create_machine_global', 'existing_guest_mars_matches',
                        'build_and_install_guest_mars', 'publish_guest_rust_toolchain',
                        'check_two_manager_clearance'):
            with self.subTest(failing=failing), ExitStack() as stack:
                patches = {name: stack.enter_context(mock.patch.object(MOD, name, return_value=value))
                           for name, value in defaults.items()}
                failure = MOD.Refusal('injected failure')
                if failing == 'check_two_manager_clearance':
                    patches[failing].side_effect = [None, failure, None]
                else:
                    patches[failing].side_effect = failure
                rc, _out, err = self._run_cli(['--apply'])
                self.assertEqual(rc, 1, err)
                self.assertIn('injected failure', err)
                self.assertFalse(os.path.lexists(marker))
                patches[failing].side_effect = None
                rc, out, err = self._run_cli(['--apply'])
                self.assertEqual(rc, 0, err)
                self.assertEqual(json.loads(out)['mars_install']['status'], 'built_and_installed')
                self.assertFalse(os.path.lexists(marker))

        # Final clearance is mandatory on both success and provisioning failure.
        for provisioning_failed in (False, True):
            for clearance_error in (MOD.Refusal('Leftover MARS units'),
                                    MOD.Refusal('Failed to query guest system systemd manager'),
                                    subprocess.TimeoutExpired('systemctl', 15)):
                with self.subTest(provisioning_failed=provisioning_failed,
                                  clearance_error=str(clearance_error)), ExitStack() as stack:
                    patches = {name: stack.enter_context(mock.patch.object(MOD, name, return_value=value))
                               for name, value in defaults.items()}
                    checks = [None, clearance_error] if provisioning_failed else [None, None, clearance_error]
                    patches['check_two_manager_clearance'].side_effect = checks
                    if provisioning_failed:
                        patches['install_guest_apt_packages'].side_effect = MOD.Refusal('provisioning failed')
                    rc, _out, err = self._run_cli(['--apply'])
                    self.assertEqual(rc, 1, err)
                    self.assertIn('Provisioning marker retained', err)
                    self.assertEqual(json.loads(Path(marker).read_text())['phase'], 'provisioning')
                    patches['install_guest_apt_packages'].reset_mock(side_effect=True)
                    rc, _out, err = self._run_cli(['--apply'])
                    self.assertEqual(rc, 1, err)
                    self.assertIn('unresolved active', err)
                    patches['install_guest_apt_packages'].assert_not_called()
                    os.rename(marker, marker + f'.retained-{provisioning_failed}-{type(clearance_error).__name__}')

        # A foreign pre-existing marker must never be removed.
        MOD.write_exclusive_file(marker, 'foreign marker')
        with ExitStack() as stack:
            patches = {name: stack.enter_context(mock.patch.object(MOD, name, return_value=value))
                       for name, value in defaults.items()}
            rc, _out, err = self._run_cli(['--apply'])
            self.assertEqual(rc, 1)
            self.assertIn('unresolved active', err)
            patches['install_guest_apt_packages'].assert_not_called()
            self.assertEqual(Path(marker).read_text(), 'foreign marker')
        with self.assertRaises(FileExistsError):
            with MOD.provisioning_marker(marker, {}, mock.Mock()):
                self.fail('foreign marker admitted')
        self.assertEqual(Path(marker).read_text(), 'foreign marker')
        os.rename(marker, marker + '.foreign')
        with self.assertRaises(MOD.Refusal):
            with MOD.provisioning_marker(marker, {}, mock.Mock()):
                os.rename(marker, marker + '.owned')
                MOD.write_exclusive_file(marker, 'replacement marker')
                raise MOD.Refusal('failed after marker replacement')
        self.assertEqual(Path(marker).read_text(), 'replacement marker')
        os.rename(marker, marker + '.replacement')
        with self.assertRaises(TypeError):
            with MOD.provisioning_marker(marker, {'invalid': object()}, mock.Mock()):
                self.fail('invalid marker admitted')
        self.assertFalse(os.path.lexists(marker))

        def replace_during_clearance():
            os.rename(marker, marker + '.cleared-owned')
            MOD.write_exclusive_file(marker, 'replacement during clearance')

        with MOD.provisioning_marker(marker, {}, replace_during_clearance):
            pass
        self.assertEqual(Path(marker).read_text(), 'replacement during clearance')

    def test_plan_is_offline_and_enforces_isolated_lima_yaml(self):
        rc, out, err = self._run_cli(
            ['--vm', 'mars-linux', '--home-dir', self.home_dir, '--plan'],
            runner=lambda *a, **kw: (_ for _ in ()).throw(AssertionError('no probes in --plan')),
        )
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc['mode'], 'plan')
        self.assertIn('mounts: []', doc['lima_yaml'])
        self.assertIn('forwardAgent: false', doc['lima_yaml'])
        self.assertEqual(doc['persistent_fstypes'], ['btrfs', 'ext4', 'xfs'])
        self.assertIn('/opt/rust/bin', doc['rust_publication'])
        prereqs = '\n'.join(doc['remaining_prerequisites'])
        self.assertIn('--vm mars-linux', prereqs)
        self.assertNotIn('<guest-repo', prereqs)

    def test_setup_and_run_share_the_rust_clean_version_contract(self):
        run_spec = importlib.util.spec_from_file_location(
            'macos_run_version_test', SCRIPT_PATH.with_name('mars-macos-run.py'))
        run_mod = importlib.util.module_from_spec(run_spec)
        run_spec.loader.exec_module(run_mod)
        valid_tree = '0123456789abcdef' * 4
        for module in (MOD, run_mod):
            for valid in (CLEAN_VERSION_EXPECTED, CLEAN_VERSION_EXPECTED.rstrip('\n'),
                          CLEAN_VERSION_EXPECTED.replace('\n', '\r\n'),
                          CLEAN_VERSION_EXPECTED + f'cli_tree_sha256={valid_tree}\n',
                          CLEAN_VERSION_EXPECTED + 'cli_tree_sha256=unknown\n'):
                self.assertEqual(module.version_identity(valid),
                                 ('0.3.0', '0.3.0', EXPECTED_REV, 'clean'))
            for invalid in (
                'mars 0.3.0\n',
                CLEAN_VERSION_EXPECTED.replace('package_version=0.3.0', 'package_version=0.3.1'),
                CLEAN_VERSION_EXPECTED.replace('source_state=clean', 'source_state=dirty'),
                CLEAN_VERSION_EXPECTED.replace('source_state=clean', 'source_state=unknown'),
                CLEAN_VERSION_EXPECTED.replace(EXPECTED_REV, 'a' * 39),
                CLEAN_VERSION_EXPECTED.replace(EXPECTED_REV, 'A' * 40),
                CLEAN_VERSION_EXPECTED + 'cli_tree_sha256=invalid\n',
                CLEAN_VERSION_EXPECTED + f'cli_tree_sha256={valid_tree.upper()}\n',
                CLEAN_VERSION_EXPECTED + f'cli_tree_sha256={valid_tree}\nextra\n',
                CLEAN_VERSION_EXPECTED + '\n',
            ):
                with self.subTest(parser=module.__name__, invalid=invalid):
                    with self.assertRaises(module.Refusal):
                        module.version_identity(invalid)

    def test_default_vm_memory_sizing_clamps_fallbacks_and_explicit_override(self):
        page_size = 4096
        for host_gib, expected in (
            (8, '8GiB'),
            (16, '8GiB'),
            (32, '8GiB'),
            (48, '12GiB'),
            (64, '16GiB'),
            (128, '16GiB'),
        ):
            pages = (host_gib * (1024 ** 3)) // page_size
            got = MOD.default_vm_memory_gib(
                lambda name, p=pages: p if name == 'SC_PHYS_PAGES' else page_size
            )
            self.assertEqual(got, expected, f'host_gib={host_gib}')

        # Nonpositive and error sysconf values fall back deterministically to 8GiB
        self.assertEqual(MOD.default_vm_memory_gib(lambda _name: 0), '8GiB')
        self.assertEqual(MOD.default_vm_memory_gib(lambda _name: -1), '8GiB')

        def fail_sysconf(_name):
            raise OSError('unsupported')

        self.assertEqual(MOD.default_vm_memory_gib(fail_sysconf), '8GiB')

        # Explicit --memory overrides auto-sizing in --plan without subprocesses
        rc, out, err = self._run_cli(
            ['--vm', 'mars-linux', '--home-dir', self.home_dir, '--memory', '10GiB', '--plan'],
            runner=lambda *a, **kw: (_ for _ in ()).throw(AssertionError('no probes in --plan')),
        )
        self.assertEqual(rc, 0, err)
        self.assertIn('memory: "10GiB"', json.loads(out)['lima_yaml'])

    def test_managed_mode_unconditionally_refuses_apply(self):
        for env_key in ('MARS_MANAGED_EXECUTION', 'MARS_REQUIRE_ADMISSION_GATE'):
            rc, _out, err = self._run_cli(
                ['--vm', 'mars-linux', '--home-dir', self.home_dir, '--apply'],
                runner=lambda *a, **kw: FakeResult(0),
                env={env_key: '1'},
            )
            self.assertEqual(rc, 1)
            self.assertIn('Managed execution mode unconditionally refuses', err)

    def test_vm_ownership_rejects_runbook_missing_symlink_and_mismatched_machine_id(self):
        mid = 'abcdef0123456789abcdef0123456789'

        # 1. Manual qualification runbook VM must be rejected
        self._write_record(created_by='mars-macos-interim-qualification-runbook', machine_id=mid)
        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.verify_vm_ownership(self.home_dir, 'mars-linux',
                                    lambda *a, **kw: FakeResult(0, mid + '\n'))
        self.assertIn('mars-macos-interim-qualification-runbook', str(ctx.exception))

        # 2. Mismatched live /etc/machine-id rejected
        os.unlink(MOD.vm_record_path(self.home_dir, 'mars-linux'))
        self._write_record(machine_id=mid)
        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.verify_vm_ownership(self.home_dir, 'mars-linux',
                                    lambda *a, **kw: FakeResult(0, '99999999999999999999999999999999\n'))
        self.assertIn('machine-id', str(ctx.exception))

        # 3. All-zero machine-id rejected even when record and live match
        os.unlink(MOD.vm_record_path(self.home_dir, 'mars-linux'))
        self._write_record(machine_id='0' * 32)
        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.verify_vm_ownership(self.home_dir, 'mars-linux',
                                    lambda *a, **kw: FakeResult(0, '0' * 32 + '\n'))
        self.assertIn('non-zero lowercase hex', str(ctx.exception))

        # 4. Symlink record rejected
        if os.name == 'posix':
            rec = MOD.vm_record_path(self.home_dir, 'mars-linux')
            os.unlink(rec)
            real_target = os.path.join(self.home_dir, 'real-rec')
            with open(real_target, 'w', encoding='utf-8') as stream:
                stream.write(f'created_by=mars-macos-setup\nprovider=lima\nname=mars-linux\nmachine_id={mid}\n')
            os.symlink(real_target, rec)
            with self.assertRaises(MOD.Refusal) as ctx:
                MOD.verify_vm_ownership(self.home_dir, 'mars-linux',
                                        lambda *a, **kw: FakeResult(0, mid + '\n'))
            self.assertIn('regular non-symlink', str(ctx.exception))

    def test_host_lima_default_or_override_yaml_refused_before_vm_start(self):
        for cfg_name in ('override.yaml', 'default.yaml'):
            lima_home = os.path.join(self.home_dir, f'lima-{cfg_name}')
            cfg_dir = os.path.join(lima_home, '_config')
            os.makedirs(cfg_dir)
            with open(os.path.join(cfg_dir, cfg_name), 'w', encoding='utf-8') as stream:
                stream.write('mounts:\n  - location: "~"\n')

            def fake_run(argv, capture=False, timeout=None, input_bytes=None):
                if argv[:3] == ['git', '-C', '/repo'] and argv[3] == 'rev-parse':
                    return FakeResult(0, EXPECTED_REV + '\n')
                if argv[:3] == ['git', '-C', '/repo'] and argv[3] == 'show':
                    return FakeResult(0, VALID_TOOLCHAIN_TOML)
                if argv == ['limactl', 'list', '-q']:
                    return FakeResult(0, '')
                raise AssertionError(f'limactl start must not run when {cfg_name} exists: {argv}')

            rc, _out, err = self._run_cli(
                ['--vm', 'mars-linux', '--home-dir', self.home_dir, '--mars-source', '/repo', '--apply'],
                runner=fake_run,
                env={'LIMA_HOME': lima_home},
            )
            self.assertEqual(rc, 1)
            self.assertIn(cfg_name, err)

        # When LIMA_HOME is unset, preflight must inspect actual host $HOME/.lima, not --home-dir
        real_user_home = os.path.join(self.home_dir, 'real-user-home')
        os.makedirs(os.path.join(real_user_home, '.lima', '_config'))
        with open(os.path.join(real_user_home, '.lima', '_config', 'default.yaml'), 'w', encoding='utf-8') as stream:
            stream.write('mounts: []\n')
        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.verify_host_lima_config_isolation({'HOME': real_user_home})
        self.assertIn('default.yaml', str(ctx.exception))

    @unittest.skipIf(os.name != 'posix', 'POSIX symlinks required')
    def test_new_vm_creation_refuses_stale_record_or_dangling_symlink(self):
        rec = MOD.vm_record_path(self.home_dir, 'mars-linux')
        os.symlink('/nonexistent/dangling-target', rec)

        def fake_run(argv, capture=False, timeout=None, input_bytes=None):
            if argv[:3] == ['git', '-C', '/repo'] and argv[3] == 'rev-parse':
                return FakeResult(0, EXPECTED_REV + '\n')
            if argv[:3] == ['git', '-C', '/repo'] and argv[3] == 'show':
                return FakeResult(0, VALID_TOOLCHAIN_TOML)
            if argv == ['limactl', 'list', '-q']:
                return FakeResult(0, '')
            raise AssertionError(f'unexpected call after dangling record refusal: {argv}')

        rc, _out, err = self._run_cli(
            ['--vm', 'mars-linux', '--home-dir', self.home_dir, '--mars-source', '/repo', '--apply'],
            runner=fake_run,
        )
        self.assertEqual(rc, 1)
        self.assertIn('ownership record path already exists', err)

    def test_committed_toolchain_ignores_uncommitted_working_tree_edits(self):
        # Create a real temporary git repo with committed 1.94.1 and dirty working tree 1.0.0
        repo_dir = os.path.join(self.home_dir, 'git-repo')
        os.makedirs(repo_dir)
        git_env = {**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}
        git_base = ['git', '-C', repo_dir, '-c', 'commit.gpgsign=false', '-c', f'core.hooksPath={os.devnull}']
        subprocess.run(['git', 'init', '-q', repo_dir], check=True, env=git_env)
        subprocess.run(git_base + ['config', 'user.name', 'Test'], check=True, env=git_env)
        subprocess.run(git_base + ['config', 'user.email', 'test@example.com'], check=True, env=git_env)
        tc_file = os.path.join(repo_dir, 'rust-toolchain.toml')
        with open(tc_file, 'w', encoding='utf-8') as stream:
            stream.write(VALID_TOOLCHAIN_TOML)
        subprocess.run(git_base + ['add', 'rust-toolchain.toml'], check=True, env=git_env)
        subprocess.run(git_base + ['commit', '-q', '-m', 'init'], check=True, env=git_env)
        # Mutate working tree without committing
        with open(tc_file, 'w', encoding='utf-8') as stream:
            stream.write('[toolchain]\nchannel = "nightly-dirty"\n')

        rev, channel = MOD.resolve_source_revision_and_toolchain(repo_dir, MOD.command)
        self.assertEqual(len(rev), 40)
        self.assertEqual(channel, '1.94.1')

    def test_fresh_vm_full_apply_flow_linger_rustup_bootstrap_and_two_manager_clearance(self):
        calls = []
        rustc = '/home/alice/.rustup/toolchains/1.94.1-aarch64-unknown-linux-gnu/bin/rustc'
        rustup_bootstrapped = {'done': False}
        mars_installed = {'done': False}
        vm_created = {'done': False}
        mid = 'abcdef0123456789abcdef0123456789'

        def fake_run(argv, capture=False, timeout=None, input_bytes=None):
            calls.append(argv)
            if argv == ['git', '-C', '/repo', 'rev-parse', 'HEAD']:
                return FakeResult(0, EXPECTED_REV + '\n')
            if argv == ['git', '-C', '/repo', 'show', f'{EXPECTED_REV}:rust-toolchain.toml']:
                return FakeResult(0, VALID_TOOLCHAIN_TOML)
            if argv == ['git', '-C', '/repo', 'bundle', 'create', '-', 'HEAD']:
                return FakeResult(0, b'FAKE-BUNDLE-BYTES')
            if argv == ['limactl', 'list', '-q']:
                return FakeResult(0, 'mars-linux\n' if vm_created['done'] else '')
            if argv[:4] == ['limactl', 'start', '--name=mars-linux', '--mount-none']:
                vm_created['done'] = True
                self.assertTrue(os.path.exists(MOD.vm_creating_path(self.home_dir, 'mars-linux')))
                with open(argv[-1], 'r', encoding='utf-8') as stream:
                    yaml_body = stream.read()
                self.assertIn('mounts: []', yaml_body)
                self.assertIn('forwardAgent: false', yaml_body)
                return FakeResult(0, '')
            if argv == ['limactl', 'list', 'mars-linux']:
                return FakeResult(0, 'NAME STATUS\nmars-linux Running\n')
            if argv[-2:] == ['/bin/cat', '/etc/machine-id']:
                return FakeResult(0, mid + '\n')
            if '/bin/sh' in argv and 'sudo -n true' in argv[-1]:
                return FakeResult(0, 'alice 501 /home/alice\n')
            if 'enable-linger' in argv:
                self.assertEqual(argv[-3:], ['enable-linger', '--', 'alice'])
                return FakeResult(0, '')
            if 'show-user' in argv:
                self.assertEqual(argv[-4:], ['show-user', '501', '-p', 'Linger', '--value'][-4:])
                return FakeResult(0, 'yes\n')
            if '/bin/sh' in argv and 'missing_runtime_dir' in argv[-3]:
                return FakeResult(0, 'ok\n')
            if '/usr/bin/systemctl' in argv:
                self.assertIn('--all', argv)
                self.assertIn('--no-legend', argv)
                self.assertIn('--no-pager', argv)
                self.assertIn('--plain', argv)
                self.assertIn('mars-macos-*', argv)
                self.assertIn('mars-process-*', argv)
                return FakeResult(0, '')
            if 'systemd-run' in ' '.join(argv) and 'apt-get' in argv[-1]:
                self.assertTrue(os.path.exists(MOD.vm_active_path(self.home_dir, 'mars-linux')))
                return FakeResult(0, '')
            if '/usr/bin/python3' in argv and '--create' in argv:
                paths = argv[argv.index('--create') + 1:]
                return FakeResult(0, json.dumps([
                    {'input': p, 'resolved': p, 'fstype': 'ext4', 'target': '/'} for p in paths
                ]))
            if '/usr/bin/python3' in argv and '--check' in argv:
                self.assertEqual(argv[-1], '/home/alice')
                return FakeResult(0, '[]')
            if '/usr/bin/python3' in argv and 'boot_id' in argv[argv.index('-c') + 1]:
                return FakeResult(0, json.dumps({'status': 'created', 'boot_id': 'b1'}))
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION_EXPECTED if mars_installed['done'] else CLEAN_VERSION_STALE)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            if argv[-3:] == ['/usr/bin/test', '-x', '/home/alice/.cargo/bin/rustup']:
                return FakeResult(0 if rustup_bootstrapped['done'] else 1)
            if argv[-3:] == ['/usr/bin/test', '-x', '/usr/bin/rustup']:
                return FakeResult(1)
            if 'sh.rustup.rs' in ' '.join(argv):
                self.assertTrue(os.path.exists(MOD.vm_active_path(self.home_dir, 'mars-linux')))
                rustup_bootstrapped['done'] = True
                return FakeResult(0, '')
            if 'toolchain install' in ' '.join(argv):
                self.assertTrue(os.path.exists(MOD.vm_active_path(self.home_dir, 'mars-linux')))
                self.assertIn('--profile minimal --component clippy --component rustfmt', ' '.join(argv))
                return FakeResult(0, '')
            if argv[-4:] == ['which', '--toolchain', '1.94.1', 'rustc']:
                self.assertEqual(argv[-5], '/home/alice/.cargo/bin/rustup')
                return FakeResult(0, rustc + '\n')
            if MOD.GUEST_PUBLISH_RUST_SCRIPT in argv:
                self.assertTrue(os.path.exists(MOD.vm_active_path(self.home_dir, 'mars-linux')))
                self.assertEqual(argv[argv.index('sudo'):argv.index('--scope') + 2],
                                 ['sudo', '-n', '/usr/bin/systemd-run', '--scope', '--collect'])
                self.assertIn('--expand-environment=no', argv)
                self.assertEqual(argv[-4:], [rustc.rsplit('/', 2)[0],
                                            '1.94.1-aarch64-unknown-linux-gnu', '1.94.1', '501'])
                return FakeResult(0, '')
            if 'cat > "$1"' in ' '.join(argv):
                return FakeResult(0, '')
            if 'list-heads' in argv:
                return FakeResult(0, f'{EXPECTED_REV} HEAD\n')
            if 'checkout --quiet --detach' in ' '.join(argv):
                self.assertNotIn('rm -rf', ' '.join(argv))
                self.assertIn('existing_checkout_refused', ' '.join(argv))
                return FakeResult(0, '')
            if 'rev-parse' in argv and 'HEAD' in argv:
                return FakeResult(0, EXPECTED_REV + '\n')
            if '--porcelain' in argv:
                return FakeResult(0, '')
            if 'cargo build --locked --release --bin mars' in ' '.join(argv):
                self.assertIn('CARGO_INCREMENTAL=0', ' '.join(argv))
                self.assertIn('CARGO_PROFILE_RELEASE_OPT_LEVEL=1', ' '.join(argv))
                self.assertIn('--bin mars --jobs 1', ' '.join(argv))
                self.assertIn('env -u MARS_SOURCE_STATE -u MARS_SOURCE_REVISION', ' '.join(argv))
                self.assertIn('run "$5" cargo build', ' '.join(argv))
                return FakeResult(0, '')
            if '/usr/bin/install' in argv:
                self.assertTrue(argv[-1].startswith('/usr/local/bin/.mars.tmp.'))
                return FakeResult(0, '')
            if '/usr/bin/mv' in argv:
                mars_installed['done'] = True
                return FakeResult(0, '')
            if 'mars-stale-build-prune' in argv:
                return FakeResult(0, '')
            if 'mars-checkout-cleanup' in argv:
                return FakeResult(0, '')
            raise AssertionError(f'unexpected argv: {argv}')

        rc, out, err = self._run_cli(
            ['--vm', 'mars-linux', '--home-dir', self.home_dir, '--mars-source', '/repo', '--apply'],
            runner=fake_run,
        )
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertTrue(doc['created_now'])
        self.assertEqual(doc['mars_install']['status'], 'built_and_installed')
        self.assertEqual(doc['mars_install']['rustup_bin'], '/home/alice/.cargo/bin/rustup')
        self.assertFalse(os.path.exists(MOD.vm_creating_path(self.home_dir, 'mars-linux')))
        self.assertFalse(os.path.exists(MOD.vm_active_path(self.home_dir, 'mars-linux')))
        self.assertIsNone(doc['mars_install']['checkout_dir'])
        prereq_text = '\n'.join(doc['remaining_prerequisites'])
        self.assertNotIn('mars-src/', prereq_text)
        self.assertIn('--repo set to your guest-private repository path', prereq_text)
        systemd_calls = [' '.join(a) for a in calls if 'systemd-run' in ' '.join(a)]
        self.assertGreaterEqual(len(systemd_calls), 4)
        for cmd_text in systemd_calls:
            self.assertIn('--scope --collect --expand-environment=no', cmd_text)
        # Verify two-manager check happened BEFORE apt-get
        apt_idx = next(i for i, a in enumerate(calls) if 'apt-get' in ' '.join(a))
        pre_apt_systemctl = [a for a in calls[:apt_idx] if '/usr/bin/systemctl' in a]
        self.assertEqual(len(pre_apt_systemctl), 2)

        calls.clear()
        rc, out, err = self._run_cli(
            ['--vm', 'mars-linux', '--home-dir', self.home_dir, '--mars-source', '/repo',
             '--no-build', '--apply'], runner=fake_run)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['mars_install']['status'], 'up_to_date')
        install_idx = next(i for i, a in enumerate(calls) if 'toolchain install' in ' '.join(a))
        publish_idx = next(i for i, a in enumerate(calls) if MOD.GUEST_PUBLISH_RUST_SCRIPT in a)
        self.assertLess(install_idx, publish_idx)
        self.assertFalse(any('bundle' in a or '/usr/bin/install' in a for a in calls))

        if os.name == 'posix':
            vendor = Path(self.home_dir) / 'vendor'
            (vendor / 'crate').mkdir(parents=True)
            (vendor / 'crate' / 'Cargo.toml').touch()
            with mock.patch.object(MOD, 'publish_guest_cargo_vendor') as publish:
                rc, out, err = self._run_cli(
                    ['--mars-source', '/repo', '--no-build', '--apply',
                     '--publish-cargo-vendor', str(vendor)], runner=fake_run)
                self.assertEqual(rc, 0, err)
                publish.assert_called_once_with('mars-linux', str(vendor), 501, fake_run)
                self.assertTrue(json.loads(out)['cargo_publication']['offline'])

        # Controlled --no-build refusal on stale binary must clear .active after final two-manager check
        mars_installed['done'] = False
        rc, _out, err = self._run_cli(
            ['--vm', 'mars-linux', '--home-dir', self.home_dir, '--mars-source', '/repo',
             '--no-build', '--apply'],
            runner=fake_run,
        )
        self.assertEqual(rc, 1)
        self.assertIn('--no-build', err)
        self.assertFalse(os.path.exists(MOD.vm_active_path(self.home_dir, 'mars-linux')))

    @unittest.skipUnless(os.name == 'posix', 'POSIX vendor traversal required')
    def test_cargo_vendor_publication_is_opt_in_and_validated_for_plan_and_apply(self):
        source = Path(self.home_dir) / 'vendor'
        crate = source / 'example-1.0'
        crate.mkdir(parents=True)
        runner = mock.Mock(side_effect=AssertionError('no VM probes expected'))
        flag = ['--publish-cargo-vendor', str(source)]
        rc, out, err = self._run_cli(['--plan'], runner=runner)
        self.assertEqual(rc, 0, err)
        self.assertNotIn('cargo_publication', json.loads(out))
        rc, _, err = self._run_cli(['--plan', *flag], runner=runner)
        self.assertEqual(rc, 1)
        self.assertIn('crate directory', err)
        (crate / 'Cargo.toml').write_text('[package]\n')
        MOD.validate_cargo_vendor(source)
        rc, out, err = self._run_cli(['--plan', *flag], runner=runner)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['cargo_publication'], {
            'source': str(source), 'destination': '/opt/rust/cargo/vendor',
            'config': '/opt/rust/cargo/config.toml', 'offline': True,
        })
        rc, _, err = self._run_cli(['--check', *flag], runner=runner)
        self.assertEqual(rc, 1)
        self.assertIn('requires --plan or --apply', err)
        for bad in ('relative', str(source / 'missing'), str(crate / 'Cargo.toml')):
            rc, _, err = self._run_cli(['--apply', '--publish-cargo-vendor', bad], runner=runner)
            self.assertEqual(rc, 1, err)
        runner.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks required')
    def test_cargo_vendor_refuses_symlinks_and_credentials_before_transfer(self):
        source = Path(self.home_dir) / 'vendor'
        crate = source / 'example'
        crate.mkdir(parents=True)
        (crate / 'Cargo.toml').touch()
        alias = source.with_name('alias')
        alias.symlink_to(source)
        with self.assertRaisesRegex(MOD.Refusal, 'non-symlink'):
            MOD.validate_cargo_vendor(alias)
        runner = mock.Mock()
        for target in ('Cargo.toml', 'missing', '..'):
            link = crate / 'link'
            link.symlink_to(target)
            with self.assertRaisesRegex(MOD.Refusal, 'symlink'):
                MOD.publish_guest_cargo_vendor('mars-linux', source, 501, runner)
            link.unlink()
        for name in ('credentials', 'credentials.toml', '.credentials', '.credentials.toml'):
            (crate / name).touch()
            with self.assertRaisesRegex(MOD.Refusal, 'credential'):
                MOD.publish_guest_cargo_vendor('mars-linux', source, 501, runner)
            (crate / name).unlink()
        runner.assert_not_called()

    @unittest.skipUnless(sys.platform in ('darwin', 'linux'), 'Atomic exchange required')
    def test_cargo_vendor_publication_swaps_and_restores_on_verification_failure(self):
        root = Path(self.home_dir).resolve()
        source = root / 'local vendor'
        crate = source / 'demo'
        crate.mkdir(parents=True)
        manifest = crate / 'Cargo.toml'
        manifest.write_text('old')
        manifest.chmod(0o777)
        published = root / 'rust' / 'cargo'
        published.parent.mkdir(mode=0o755)
        # macOS can inherit a different group from the temporary directory.
        if published.parent.stat().st_gid != os.getegid():
            os.chown(published.parent, -1, os.getegid())
        script = MOD.GUEST_PUBLISH_CARGO_SCRIPT
        self.assertIn('renameat2', script)
        self.assertIn('CARGO_HOME=/opt/rust/cargo', script)
        self.assertIn('user=guest_uid, group=guest_gid, extra_groups=[]', script)
        # Run the real archive transfer, verification and exchange as the fixture owner.
        script = (script.replace("Path('/opt/rust/cargo')", f'Path({str(published)!r})')
                  .replace("'CARGO_HOME=/opt/rust/cargo'", repr(f'CARGO_HOME={published}'))
                  .replace("'/usr/bin/python3'", repr(sys.executable))
                  .replace('root_uid, root_gid = 0, 0', 'root_uid, root_gid = os.getuid(), os.getegid()')
                  .replace('reversed(published.parents)', '(published.parent,)')
                  .replace('user=guest_uid, group=guest_gid, extra_groups=[],', ''))
        if sys.platform == 'darwin':
            script = (script.replace('.renameat2', '.renameatx_np')
                      .replace('renameat2(-100, os.fsencode(left), -100,',
                               'renameat2(-2, os.fsencode(left), -2,'))

        def publish(fail=False):
            def runner(argv, **kwargs):
                self.assertIn('--scope', argv)
                self.assertIn('--collect', argv)
                self.assertIn('--expand-environment=no', argv)
                self.assertIn('-n', argv)
                code = script
                if fail:
                    code = code.replace('            verify()', '            raise RuntimeError("probe failed")')
                return MOD.command([sys.executable, '-I', '-c', code, *argv[argv.index('-c') + 2:]], **kwargs)

            MOD.publish_guest_cargo_vendor('mars-linux', source, os.getuid(), runner)

        with self.assertRaisesRegex(MOD.Refusal, 'probe failed'):
            publish(fail=True)
        self.assertFalse(published.exists())
        publish()
        config = (published / 'config.toml').read_text()
        self.assertIn('replace-with = "vendored-sources"', config)
        self.assertIn('directory = "/opt/rust/cargo/vendor"', config)
        self.assertIn('[net]\noffline = true', config)
        for path in [published, *published.rglob('*')]:
            self.assertEqual(path.stat().st_mode & 0o7777, 0o755 if path.is_dir() else 0o644)
            self.assertEqual(path.stat().st_uid, os.getuid())
        old = published.stat().st_ino
        manifest.write_text('new')
        with self.assertRaisesRegex(MOD.Refusal, 'probe failed'):
            publish(fail=True)
        installed = published / 'vendor' / 'demo' / 'Cargo.toml'
        self.assertEqual(installed.read_text(), 'old')
        self.assertEqual(published.stat().st_ino, old)
        publish()
        self.assertEqual(installed.read_text(), 'new')
        self.assertNotEqual(published.stat().st_ino, old)
        self.assertEqual(list(published.parent.glob('.cargo-stage-*')), [])

    def test_guest_rust_publication_refuses_invalid_sysroot_paths_before_sudo(self):
        for rustc in ('/home/alice/.cargo/bin/rustc',
                      '/home/alice/.rustup/toolchains/1.94.0-aarch64-unknown-linux-gnu/bin/rustc',
                      '/home/alice/.rustup/toolchains/1.94.1/../other/bin/rustc',
                      '/home/alice/.rustup/toolchains/1.94.1/nested/bin/rustc'):
            with self.subTest(rustc=rustc):
                runner = mock.Mock(return_value=FakeResult(0, rustc + '\n'))
                with self.assertRaises(MOD.Refusal):
                    MOD.publish_guest_rust_toolchain(
                        'mars-linux', '/home/alice', 501, '/usr/bin/rustup', '1.94.1', runner)
                runner.assert_called_once()

    def test_guest_rust_publication_surfaces_scoped_verification_failure(self):
        runner = mock.Mock(side_effect=[
            FakeResult(0, '/home/alice/.rustup/toolchains/1.94.1/bin/rustc\n'),
            FakeResult(1, stderr='isolated version probe failed'),
        ])
        with self.assertRaisesRegex(MOD.Refusal, 'isolated version probe failed'):
            MOD.publish_guest_rust_toolchain(
                'mars-linux', '/home/alice', 501, '/usr/bin/rustup', '1.94.1', runner)

    def test_system_only_rustup_uses_rustup_run_without_home_cargo_proxy(self):
        build_argvs = []

        def fake_run(argv, capture=False, timeout=None, input_bytes=None):
            if argv == ['git', '-C', '/repo', 'bundle', 'create', '-', 'HEAD']:
                return FakeResult(0, b'BUNDLE')
            if 'cat > "$1"' in ' '.join(argv):
                return FakeResult(0, '')
            if 'list-heads' in argv:
                return FakeResult(0, f'{EXPECTED_REV} HEAD\n')
            if 'checkout --quiet --detach' in ' '.join(argv):
                self.assertNotIn('rm -rf', ' '.join(argv))
                self.assertIn('existing_checkout_refused', ' '.join(argv))
                return FakeResult(0, '')
            if 'rev-parse' in argv:
                return FakeResult(0, EXPECTED_REV + '\n')
            if '--porcelain' in argv:
                return FakeResult(0, '')
            if argv[-3:] == ['/usr/bin/test', '-x', '/home/alice/.cargo/bin/rustup']:
                return FakeResult(1)  # absent
            if argv[-3:] == ['/usr/bin/test', '-x', '/usr/bin/rustup']:
                return FakeResult(0)  # system-only rustup present
            if 'toolchain install' in ' '.join(argv):
                self.assertEqual(argv[-2], '/usr/bin/rustup')
                return FakeResult(0, '')
            if 'cargo build --locked --release --bin mars' in ' '.join(argv):
                build_argvs.append(argv)
                return FakeResult(0, '')
            if '/usr/bin/install' in argv:
                return FakeResult(0, '')
            if '/usr/bin/mv' in argv:
                return FakeResult(0, '')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION_EXPECTED)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            if 'mars-stale-build-prune' in argv:
                return FakeResult(0, '')
            if 'mars-checkout-cleanup' in argv:
                return FakeResult(0, '')
            raise AssertionError(f'unexpected argv: {argv}')

        info = MOD.build_and_install_guest_mars(
            'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
            '/home/alice', 501, '/home/alice/mars-src', fake_run,
        )
        self.assertEqual(info['rustup_bin'], '/usr/bin/rustup')
        self.assertEqual(len(build_argvs), 1)
        self.assertEqual(build_argvs[0][-2], '/usr/bin/rustup')
        self.assertNotIn('/home/alice/.cargo/bin/cargo', ' '.join(build_argvs[0]))

    def test_build_refuses_bundle_mismatch_checkout_race_and_dirty_guest_checkout(self):
        # 1. Bundled HEAD mismatch
        cleaned_bundles = []

        def bad_bundle_run(argv, capture=False, timeout=None, input_bytes=None):
            if 'bundle' in argv and 'create' in argv:
                return FakeResult(0, b'BUNDLE')
            if 'cat > "$1"' in ' '.join(argv):
                return FakeResult(0, '')
            if 'list-heads' in argv:
                return FakeResult(0, f'{STALE_REV} HEAD\n')
            if '/bin/rm' in argv and '-f' in argv:
                cleaned_bundles.append(argv[-1])
                return FakeResult(0, '')
            raise AssertionError(f'should stop on bundle head mismatch: {argv}')

        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.build_and_install_guest_mars(
                'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
                '/home/alice', 501, '/home/alice/mars-src', bad_bundle_run,
            )
        self.assertIn('Bundled HEAD', str(ctx.exception))
        self.assertEqual(len(cleaned_bundles), 1)
        self.assertTrue(cleaned_bundles[0].startswith('/home/alice/mars-src/.mars-transfer-'))

        # 2. Dirty guest checkout refused before build
        def dirty_checkout_run(argv, capture=False, timeout=None, input_bytes=None):
            if 'bundle' in argv and 'create' in argv:
                return FakeResult(0, b'BUNDLE')
            if 'cat > "$1"' in ' '.join(argv):
                return FakeResult(0, '')
            if 'list-heads' in argv:
                return FakeResult(0, f'{EXPECTED_REV} HEAD\n')
            if 'checkout --quiet --detach' in ' '.join(argv):
                self.assertNotIn('rm -rf', ' '.join(argv))
                self.assertIn('existing_checkout_refused', ' '.join(argv))
                return FakeResult(0, '')
            if 'rev-parse' in argv:
                return FakeResult(0, EXPECTED_REV + '\n')
            if '--porcelain' in argv:
                return FakeResult(0, '?? stray.txt\n')
            raise AssertionError(f'should stop before build on dirty guest checkout: {argv}')

        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.build_and_install_guest_mars(
                'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
                '/home/alice', 501, '/home/alice/mars-src', dirty_checkout_run,
            )
        self.assertIn('not clean before build', str(ctx.exception))

    def test_linger_refuses_root_and_linger_no(self):
        with self.assertRaises(MOD.Refusal):
            MOD.ensure_nonroot_linger_and_user_session('mars-linux', 'root', 0, lambda *a, **kw: FakeResult(0))

        def linger_no_run(argv, capture=False, timeout=None):
            if 'enable-linger' in argv:
                return FakeResult(0, '')
            if 'show-user' in argv:
                return FakeResult(0, 'no\n')
            return FakeResult(0, '')

        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.ensure_nonroot_linger_and_user_session('mars-linux', 'alice', 501, linger_no_run)
        self.assertIn('Linger=yes', str(ctx.exception))

    @unittest.skipIf(os.name != 'posix', 'POSIX symlinks and permissions required')
    def test_runtime_identity_sidecar_detects_reboot_and_replacement_without_state_file(self):
        # Exercise GUEST_RUNTIME_IDENTITY_SCRIPT logic directly with a patched boot_id
        real_home = os.path.realpath(self.home_dir)
        state_root = os.path.join(real_home, 'state')
        cfg_dir = os.path.join(real_home, 'cfg')
        rt_root = os.path.join(real_home, 'rt')
        os.makedirs(state_root, mode=0o700)
        os.makedirs(cfg_dir, mode=0o700)
        cfg_path = os.path.join(cfg_dir, 'machine-global.json')
        id_path = os.path.join(cfg_dir, 'machine-global-runtime-identity.json')
        fake_boot = os.path.join(real_home, 'boot_id')
        with open(fake_boot, 'w', encoding='utf-8') as stream:
            stream.write('boot-uuid-1\n')

        script = MOD.GUEST_RUNTIME_IDENTITY_SCRIPT.replace(
            "'/proc/sys/kernel/random/boot_id'", repr(fake_boot))

        # Initial creation succeeds
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, id_path, state_root, rt_root],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)['status'], 'created')

        # Reapply with same boot_id and same runtime root succeeds (even with no machine-global-state-v1.json)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, id_path, state_root, rt_root],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)['status'], 'verified_existing')

        # Reboot recovery must not erase runtime contents or retained evidence.
        runtime_evidence = Path(rt_root, 'retained')
        runtime_evidence.write_text('keep runtime evidence')
        with open(fake_boot, 'w', encoding='utf-8') as stream:
            stream.write('boot-uuid-2\n')
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, id_path, state_root, rt_root],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('nonempty runtime root', res.stderr)
        self.assertEqual(runtime_evidence.read_text(), 'keep runtime evidence')
        runtime_evidence.unlink()

        # Restore boot_id, replace runtime root directory (keep old inode allocated via rename) -> fails closed
        with open(fake_boot, 'w', encoding='utf-8') as stream:
            stream.write('boot-uuid-1\n')
        os.rename(rt_root, rt_root + '.old')
        os.makedirs(rt_root, mode=0o700)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, id_path, state_root, rt_root],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('identity changed', res.stderr)
        # Restore original rt_root for subsequent schema checks
        os.rmdir(rt_root)
        os.rename(rt_root + '.old', rt_root)

        # Symlink runtime root refused on initial creation
        sym_rt = os.path.join(real_home, 'sym-rt')
        os.symlink(state_root, sym_rt)
        cfg2 = os.path.join(cfg_dir, 'mg2.json')
        id2 = os.path.join(cfg_dir, 'mg2-id.json')
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg2, id2, state_root, sym_rt],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('symlink component refused', res.stderr)

        # Existing config with invalid schema/bounds/protected_paths/metadata fails closed,
        # while optional repository_state_root=null is accepted (matching Rust).
        with open(cfg_path, 'r', encoding='utf-8') as stream:
            valid_cfg = json.load(stream)
        valid_with_null_opt = {**valid_cfg, 'repository_state_root': None, 'supervisor_worktree_root': None}
        with open(cfg_path, 'w', encoding='utf-8') as stream:
            json.dump(valid_with_null_opt, stream)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, id_path, state_root, rt_root],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)

        for mutated in (
            {**valid_cfg, 'extra_key': True},
            {**valid_cfg, 'roots': [{**valid_cfg['roots'][0], 'quarantine_grace_seconds': 0}]},
            {**valid_cfg, 'roots': [{**valid_cfg['roots'][0], 'quarantine_grace_seconds': 31 * 24 * 60 * 60 + 1}]},
            {**valid_cfg, 'roots': [{**valid_cfg['roots'][0], 'path': os.path.join(real_home, 'other-rt')}]},
            {**valid_cfg, 'roots': [valid_cfg['roots'][0], {
                'id': 'a' * 129, 'path': os.path.join(real_home, 'extra'),
                'protected_paths': [], 'quarantine_grace_seconds': 300,
            }]},
            {**valid_cfg, 'roots': [{**valid_cfg['roots'][0], 'protected_paths': [None]}]},
            {**valid_cfg, 'roots': [{**valid_cfg['roots'][0], 'protected_paths': [{
                'coordinate': {'root_id': 'wrong', 'relative': 'foo'},
                'retryability': 'not_retryable',
            }]}]},
            {**valid_cfg, 'roots': [{**valid_cfg['roots'][0], 'protected_paths': [{
                'coordinate': {'root_id': 'runtime', 'relative': 'bad\x85name'},
                'retryability': 'not_retryable',
            }]}]},
            {**valid_cfg, 'repository_state_root': state_root},
        ):
            with open(cfg_path, 'w', encoding='utf-8') as stream:
                json.dump(mutated, stream)
            res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, id_path, state_root, rt_root],
                                 capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0, f'should refuse mutated config: {mutated}')

        # Duplicate JSON keys must fail closed
        dup_json = json.dumps(valid_cfg).replace('{', '{"version": 2, ', 1)
        with open(cfg_path, 'w', encoding='utf-8') as stream:
            stream.write(dup_json)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, id_path, state_root, rt_root],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('duplicate JSON key', res.stderr)

        # Group-writable config must fail closed
        with open(cfg_path, 'w', encoding='utf-8') as stream:
            json.dump(valid_cfg, stream)
        os.chmod(cfg_path, 0o620)
        res = subprocess.run([sys.executable, '-I', '-c', script, cfg_path, id_path, state_root, rt_root],
                             capture_output=True, text=True, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('metadata/size/ownership', res.stderr)

    def test_reboot_reprovisions_fresh_state_and_preserves_previous_bindings(self):
        real_home = Path(os.path.realpath(self.home_dir))
        state = real_home / 'state'
        cfg_dir = real_home / 'cfg'
        runtime = real_home / 'runtime'
        state.mkdir(mode=0o700)
        cfg_dir.mkdir(mode=0o700)
        config = cfg_dir / 'machine-global.json'
        identity = cfg_dir / 'machine-global-runtime-identity.json'
        boot = real_home / 'boot_id'
        script = MOD.GUEST_RUNTIME_IDENTITY_SCRIPT.replace(
            "'/proc/sys/kernel/random/boot_id'", repr(str(boot)))
        run_spec = importlib.util.spec_from_file_location(
            'macos_run_recovery_test', SCRIPT_PATH.with_name('mars-macos-run.py'))
        run_mod = importlib.util.module_from_spec(run_spec)
        run_spec.loader.exec_module(run_mod)
        verify = run_mod.GUEST_RUNTIME_IDENTITY_VERIFY.replace(
            "'/proc/sys/kernel/random/boot_id'", repr(str(boot)))

        def setup():
            return subprocess.run([sys.executable, '-I', '-c', script, str(config),
                                   str(identity), str(state), str(runtime)],
                                  capture_output=True, text=True, check=False)

        def verify_run():
            return subprocess.run([sys.executable, '-I', '-c', verify, str(config), 'runtime'],
                                  capture_output=True, text=True, check=False)

        boot.write_text('boot-1\n')
        self.assertEqual(setup().returncode, 0)
        # Durable leases, operations, and retained evidence are deliberately opaque
        # to setup. It must preserve them, never rewrite their identity bindings.
        old_state = state / 'machine-global-state-v1.json'
        old_state.write_text('{"old_identity_bound_state": true}\n')
        retained = state / 'retention' / 'evidence'
        retained.parent.mkdir(mode=0o700)
        retained.write_bytes(b'preserved retained bytes')
        payload = json.loads(config.read_text())
        payload['roots'][0]['protected_paths'] = [{
            'coordinate': {'root_id': 'runtime', 'relative': 'keep'},
            'retryability': 'not_retryable',
        }]
        config.write_text(json.dumps(payload))
        old_config, old_identity = config.read_bytes(), identity.read_bytes()

        # Same-boot disappearance remains a refusal without recreating the root.
        runtime.rmdir()
        res = setup()
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(runtime.exists())
        boot.write_text('boot-2\n')
        self.assertNotEqual(verify_run().returncode, 0)
        res = setup()
        self.assertEqual(res.returncode, 0, res.stderr)
        result = json.loads(res.stdout)
        self.assertEqual(result['status'], 'reprovisioned_after_reboot')
        self.assertEqual(result['previous_state_root'], str(state))
        fresh_state = Path(result['state_root'])
        self.assertEqual(list(fresh_state.iterdir()), [])
        self.assertEqual(fresh_state.stat().st_mode & 0o777, 0o700)
        self.assertEqual(old_state.read_text(), '{"old_identity_bound_state": true}\n')
        self.assertEqual(retained.read_bytes(), b'preserved retained bytes')
        evidence = Path(result['retained_evidence'])
        self.assertEqual((evidence / config.name).read_bytes(), old_config)
        self.assertEqual((evidence / identity.name).read_bytes(), old_identity)
        current_config = json.loads(config.read_text())
        self.assertEqual(current_config['roots'], payload['roots'])
        self.assertEqual(current_config['state_root'], str(fresh_state))
        self.assertEqual(verify_run().returncode, 0)
        self.assertEqual(json.loads(setup().stdout)['status'], 'verified_existing')

        # Another reboot with an already recreated, empty root also starts fresh.
        (fresh_state / 'old-lease').write_text('keep lease')
        boot.write_text('boot-3\n')
        runtime.chmod(0o755)
        res = setup()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(runtime.stat().st_mode & 0o777, 0o700)
        self.assertEqual(json.loads(res.stdout)['previous_state_root'], str(fresh_state))
        self.assertEqual((fresh_state / 'old-lease').read_text(), 'keep lease')
        self.assertEqual(verify_run().returncode, 0)

        # Never adopt an existing candidate state directory or bypass custom
        # persistent bindings, even when the guest boot identity has changed.
        saved_config, saved_identity = config.read_bytes(), identity.read_bytes()
        boot.write_text('boot-4\n')
        current = json.loads(saved_config)
        config.write_text(json.dumps({**current, 'repository_state_root': str(state)}))
        res = setup()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('runtime-only config', res.stderr)
        config.write_bytes(saved_config)
        candidate = real_home / 'state-boot-boot-4'
        candidate.mkdir(mode=0o700)
        (candidate / 'retained').write_text('keep existing candidate')
        res = setup()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('existing fresh state root', res.stderr)
        self.assertEqual(config.read_bytes(), saved_config)
        self.assertEqual(identity.read_bytes(), saved_identity)
        self.assertEqual((candidate / 'retained').read_text(), 'keep existing candidate')

    @unittest.skipIf(os.name != 'posix', 'POSIX symlinks and permissions required')
    def test_persistent_dirs_script_refuses_symlink_alias_before_mutating_mode(self):
        real_home = os.path.realpath(self.home_dir)
        unrelated = os.path.join(real_home, 'unrelated')
        os.makedirs(unrelated, mode=0o755)
        os.chmod(unrelated, 0o755)
        alias = os.path.join(real_home, 'alias-state')
        os.symlink(unrelated, alias)
        cfg_dir = os.path.join(real_home, 'cfg-new')
        src_dir = os.path.join(real_home, 'src-new')
        # Replace findmnt call with a fake ext4 result so this runs offline on macOS
        patched = MOD.GUEST_PERSISTENT_DIRS_SCRIPT.replace(
            "subprocess.run(\n        ['/usr/bin/findmnt', '-n', '-o', 'FSTYPE,TARGET', '-T', real_base],\n        capture_output=True, text=True, check=False, timeout=10,\n    )",
            "type('R', (), {'returncode': 0, 'stdout': 'ext4 /\\n'})()",
        )
        self.assertNotEqual(patched, MOD.GUEST_PERSISTENT_DIRS_SCRIPT)
        res = subprocess.run(
            [sys.executable, '-I', '-c', patched, '--create', alias, cfg_dir, src_dir],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('symlink component refused', res.stderr)
        # Unrelated directory permissions and non-existent targets must remain untouched
        self.assertEqual(os.stat(unrelated).st_mode & 0o777, 0o755)
        self.assertFalse(os.path.exists(cfg_dir))
        self.assertFalse(os.path.exists(src_dir))

    def test_real_command_helper_handles_binary_input_without_stdin_conflict(self):
        res = MOD.command([sys.executable, '-c', 'import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())'],
                          capture=True, input_bytes=b'\x00binary-bundle\xff')
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, b'\x00binary-bundle\xff')

    @unittest.skipUnless(os.environ.get('MARS_TEST_LIMA_VM'),
                         'opt in with MARS_TEST_LIMA_VM naming an already-running isolated guest')
    def test_limactl_shell_preserves_argument_boundaries(self):
        vm = MOD.validate_vm_name(os.environ['MARS_TEST_LIMA_VM'])
        arguments = ['', 'two words', "single'quote", 'double"quote',
                     '$HOME', '$(printf unexpected)', '`printf unexpected`',
                     'semi;colon', '*?[abc]', 'line\nbreak', 'back\\slash', '--leading-option', '日本語']
        result = MOD.command(MOD.lima_shell_prefix(vm) + [
            '/usr/bin/python3', '-I', '-c',
            'import json, sys; print(json.dumps(sys.argv[1:]))', *arguments], capture=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), arguments)

    @unittest.skipIf(os.name != 'posix', 'POSIX /bin/sh required')
    def test_rustup_bootstrap_shell_passes_channel_not_uid(self):
        # Exercise the production RUSTUP_BOOTSTRAP_OUTER script directly, replacing only systemd-run
        inner_probe = 'printf "%s" "$1"'
        outer_with_shim = MOD.RUSTUP_BOOTSTRAP_OUTER.replace(
            'exec /usr/bin/systemd-run --user --scope --collect --expand-environment=no --unit="$2" '
            '--quiet -p Delegate=yes -- ',
            'exec ',
        )
        self.assertNotEqual(outer_with_shim, MOD.RUSTUP_BOOTSTRAP_OUTER)
        res = subprocess.run(
            ['/bin/sh', '-c', outer_with_shim, 'mars-macos-setup', '501', 'unit.scope', inner_probe, '1.94.1'],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, '1.94.1')
        self.assertIn('--default-toolchain "$1"', MOD.RUSTUP_BOOTSTRAP_INNER)

    def test_atomic_install_stages_moves_and_cleans_up_on_mv_failure(self):
        # 1. Happy path: stages with -o root -g root -m 0755 to sibling temp path, then mv -f
        install_calls = []
        mv_calls = []
        rm_calls = []

        def make_runner(mv_rc=0, rm_raises=False):
            def fake_run(argv, capture=False, timeout=None, input_bytes=None):
                if argv == ['git', '-C', '/repo', 'bundle', 'create', '-', 'HEAD']:
                    return FakeResult(0, b'BUNDLE')
                if 'cat > "$1"' in ' '.join(argv):
                    return FakeResult(0, '')
                if 'list-heads' in argv:
                    return FakeResult(0, f'{EXPECTED_REV} HEAD\n')
                if 'checkout --quiet --detach' in ' '.join(argv):
                    return FakeResult(0, '')
                if 'rev-parse' in argv:
                    return FakeResult(0, EXPECTED_REV + '\n')
                if '--porcelain' in argv:
                    return FakeResult(0, '')
                if argv[-3:] == ['/usr/bin/test', '-x', '/home/alice/.cargo/bin/rustup']:
                    return FakeResult(0)
                if 'toolchain install' in ' '.join(argv):
                    return FakeResult(0, '')
                if 'cargo build --locked --release --bin mars' in ' '.join(argv):
                    return FakeResult(0, '')
                if '/usr/bin/install' in argv:
                    install_calls.append(argv)
                    return FakeResult(0, '')
                if '/usr/bin/mv' in argv:
                    mv_calls.append(argv)
                    return FakeResult(mv_rc, '', 'mv failed' if mv_rc else '')
                if '/bin/rm' in argv:
                    rm_calls.append(argv)
                    if rm_raises:
                        raise OSError('cleanup transport error')
                    return FakeResult(0, '')
                if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                    return FakeResult(0, CLEAN_VERSION_EXPECTED)
                if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                    return FakeResult(0, ROOT_HELP)
                if 'mars-stale-build-prune' in argv:
                    return FakeResult(0, '')
                if 'mars-checkout-cleanup' in argv:
                    return FakeResult(0, '')
                raise AssertionError(f'unexpected argv: {argv}')
            return fake_run

        info = MOD.build_and_install_guest_mars(
            'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
            '/home/alice', 501, '/home/alice/mars-src', make_runner(mv_rc=0),
        )
        self.assertEqual(len(install_calls), 1)
        self.assertEqual(len(mv_calls), 1)
        self.assertEqual(rm_calls, [])
        self.assertIsNone(info['checkout_dir'])
        checkout_dir = '/home/alice/mars-src/' + info['build_unit'][len('mars-macos-'):-len('.scope')]
        inst_tail = install_calls[0][install_calls[0].index('sudo'):]
        staged_bin = inst_tail[-1]
        self.assertTrue(staged_bin.startswith('/usr/local/bin/.mars.tmp.'))
        self.assertEqual(
            inst_tail,
            ['sudo', '-n', '/usr/bin/install', '-o', 'root', '-g', 'root', '-m', '0755',
             f'{checkout_dir}/target/release/mars', staged_bin],
        )
        mv_tail = mv_calls[0][mv_calls[0].index('sudo'):]
        self.assertEqual(
            mv_tail,
            ['sudo', '-n', '/usr/bin/mv', '-f', '--', staged_bin, '/usr/local/bin/mars'],
        )

        # 2. mv failure cleans up staged_bin without masking Refusal (even if cleanup raises)
        install_calls.clear()
        mv_calls.clear()
        rm_calls.clear()
        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.build_and_install_guest_mars(
                'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
                '/home/alice', 501, '/home/alice/mars-src', make_runner(mv_rc=1, rm_raises=True),
            )
        self.assertIn('atomically install /usr/local/bin/mars', str(ctx.exception))
        self.assertEqual(len(rm_calls), 1)
        failed_staged = install_calls[0][-1]
        rm_tail = rm_calls[0][rm_calls[0].index('sudo'):]
        self.assertEqual(rm_tail, ['sudo', '-n', '/bin/rm', '-f', '--', failed_staged])

    def test_install_and_verification_failures_clean_checkout_despite_cleanup_interrupt(self):
        for stage in ('/usr/bin/install', '/usr/bin/mv', '--version', '--help'):
            with self.subTest(stage=stage):
                calls = []
                runner = self._guest_build_runner(calls)
                failure = OSError('original failure')

                def fail_run(argv, **kwargs):
                    if stage in argv:
                        raise failure
                    if '/bin/rm' in argv or 'mars-checkout-cleanup' in argv:
                        calls.append(argv)
                        raise KeyboardInterrupt()
                    return runner(argv, **kwargs)

                with self.assertRaises(OSError) as ctx:
                    MOD.build_and_install_guest_mars(
                        'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
                        '/home/alice', 501, '/home/alice/mars-src', fail_run,
                    )
                self.assertIs(ctx.exception, failure)
                self.assertEqual(len(self._call_index(calls, 'mars-checkout-cleanup')), 1)
                self.assertEqual(self._call_index(calls, 'mars-build-unit-stop'), [])

    def test_bundle_cleanup_on_unbundle_failure_without_masking_refusal(self):
        staged_bundles = []
        cleaned_bundles = []

        def unbundle_fail_run(argv, capture=False, timeout=None, input_bytes=None):
            if argv == ['git', '-C', '/repo', 'bundle', 'create', '-', 'HEAD']:
                return FakeResult(0, b'BUNDLE')
            if 'cat > "$1"' in ' '.join(argv):
                staged_bundles.append(argv[-1])
                return FakeResult(0, '')
            if 'list-heads' in argv:
                return FakeResult(0, f'{EXPECTED_REV} HEAD\n')
            if 'checkout --quiet --detach' in ' '.join(argv):
                return FakeResult(1, '', 'unbundle failed')
            if '/bin/rm' in argv and '-f' in argv:
                cleaned_bundles.append(argv[-1])
                raise subprocess.TimeoutExpired(argv, 30)
            raise AssertionError(f'unexpected argv: {argv}')

        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.build_and_install_guest_mars(
                'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
                '/home/alice', 501, '/home/alice/mars-src', unbundle_fail_run,
            )
        self.assertIn('Failed to unbundle and checkout expected_revision', str(ctx.exception))
        self.assertEqual(len(staged_bundles), 1)
        self.assertEqual(cleaned_bundles, staged_bundles)

    def test_build_passes_cargo_incremental_zero_and_bundle_transfer_timeouts(self):
        self.assertEqual(MOD.BUNDLE_TRANSFER_TIMEOUT_SECONDS, 300)
        recorded_timeouts = {}
        build_cmds = []

        def fake_run(argv, capture=False, timeout=None, input_bytes=None):
            if argv == ['git', '-C', '/repo', 'bundle', 'create', '-', 'HEAD']:
                recorded_timeouts['bundle_create'] = timeout
                return FakeResult(0, b'BUNDLE')
            if 'cat > "$1"' in ' '.join(argv):
                recorded_timeouts['bundle_write'] = timeout
                return FakeResult(0, '')
            if 'list-heads' in argv:
                return FakeResult(0, f'{EXPECTED_REV} HEAD\n')
            if 'checkout --quiet --detach' in ' '.join(argv):
                recorded_timeouts['unbundle'] = timeout
                return FakeResult(0, '')
            if 'rev-parse' in argv:
                return FakeResult(0, EXPECTED_REV + '\n')
            if '--porcelain' in argv:
                return FakeResult(0, '')
            if argv[-3:] == ['/usr/bin/test', '-x', '/home/alice/.cargo/bin/rustup']:
                return FakeResult(0)
            if 'toolchain install' in ' '.join(argv):
                return FakeResult(0, '')
            if 'cargo build --locked --release --bin mars' in ' '.join(argv):
                build_cmds.append(' '.join(argv))
                return FakeResult(0, '')
            if '/usr/bin/install' in argv:
                return FakeResult(0, '')
            if '/usr/bin/mv' in argv:
                return FakeResult(0, '')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION_EXPECTED)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            if 'mars-stale-build-prune' in argv:
                return FakeResult(0, '')
            if 'mars-checkout-cleanup' in argv:
                return FakeResult(0, '')
            raise AssertionError(f'unexpected argv: {argv}')

        MOD.build_and_install_guest_mars(
            'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
            '/home/alice', 501, '/home/alice/mars-src', fake_run,
        )
        self.assertEqual(recorded_timeouts, {
            'bundle_create': 300,
            'bundle_write': 300,
            'unbundle': 300,
        })
        self.assertEqual(len(build_cmds), 1)
        self.assertIn('CARGO_INCREMENTAL=0', build_cmds[0])
        self.assertIn('CARGO_PROFILE_RELEASE_OPT_LEVEL=1', build_cmds[0])
        self.assertIn('--bin mars --jobs 1', build_cmds[0])
        self.assertIn('env -u MARS_SOURCE_STATE -u MARS_SOURCE_REVISION', build_cmds[0])
        self.assertIn('--scope --collect --expand-environment=no', build_cmds[0])

    def _guest_build_runner(self, calls, build=None, prune=None, stop=None,
                            checkout_cleanup_rc=0):
        def respond(action, default):
            if action is None:
                return default
            if isinstance(action, BaseException):
                raise action
            return action

        def fake_run(argv, capture=False, timeout=None, input_bytes=None):
            calls.append(list(argv))
            joined = ' '.join(argv)
            if argv == ['git', '-C', '/repo', 'bundle', 'create', '-', 'HEAD']:
                return FakeResult(0, b'BUNDLE')
            if 'cat > "$1"' in joined:
                return FakeResult(0, '')
            if 'list-heads' in argv:
                return FakeResult(0, f'{EXPECTED_REV} HEAD\n')
            if 'checkout --quiet --detach' in joined:
                return FakeResult(0, '')
            if 'rev-parse' in argv:
                return FakeResult(0, EXPECTED_REV + '\n')
            if '--porcelain' in argv:
                return FakeResult(0, '')
            if argv[-3:] == ['/usr/bin/test', '-x', '/home/alice/.cargo/bin/rustup']:
                return FakeResult(0)
            if 'toolchain install' in joined:
                return FakeResult(0, '')
            if 'mars-stale-build-prune' in argv:
                return respond(prune, FakeResult(0, ''))
            if 'cargo build --locked --release --bin mars' in joined:
                return respond(build, FakeResult(0, ''))
            if 'mars-build-unit-stop' in argv:
                return respond(stop, FakeResult(0, ''))
            if 'mars-checkout-cleanup' in argv:
                return FakeResult(checkout_cleanup_rc, '',
                                  'rm failed' if checkout_cleanup_rc else '')
            if '/usr/bin/install' in argv or '/usr/bin/mv' in argv:
                return FakeResult(0, '')
            if argv[-2:] == ['/usr/local/bin/mars', '--version']:
                return FakeResult(0, CLEAN_VERSION_EXPECTED)
            if argv[-2:] == ['/usr/local/bin/mars', '--help']:
                return FakeResult(0, ROOT_HELP)
            raise AssertionError(f'unexpected argv: {argv}')
        return fake_run

    @staticmethod
    def _call_index(calls, marker):
        matches = [i for i, argv in enumerate(calls)
                   if marker in argv or (' ' in marker and marker in ' '.join(argv))]
        return matches

    def test_build_prunes_stale_checkouts_before_build_and_removes_checkout_after_install(self):
        calls = []
        info = MOD.build_and_install_guest_mars(
            'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
            '/home/alice', 501, '/home/alice/mars-src', self._guest_build_runner(calls),
        )
        self.assertIsNone(info['checkout_dir'])
        checkout_dir = next(a[-3] for a in calls if 'mars-macos-build' in a)
        self.assertTrue(checkout_dir.startswith('/home/alice/mars-src/build-'))
        nonce = checkout_dir.rsplit('/build-', 1)[1]
        self.assertEqual(info['build_unit'], f'mars-macos-build-{nonce}.scope')

        prune_idx = self._call_index(calls, 'mars-stale-build-prune')
        build_idx = self._call_index(calls, 'cargo build --locked --release --bin mars')
        checkout_idx = self._call_index(calls, 'mars-checkout-cleanup')
        self.assertEqual([len(prune_idx), len(build_idx), len(checkout_idx)], [1, 1, 1])
        self.assertLess(prune_idx[0], build_idx[0])
        self.assertLess(build_idx[0], calls.index(next(a for a in calls if '--version' in a)))
        self.assertLess(next(i for i, a in enumerate(calls) if '--help' in a), checkout_idx[0])
        self.assertEqual(self._call_index(calls, 'mars-build-unit-stop'), [])
        self.assertIn(info['build_unit'], calls[build_idx[0]])

        prune_argv = calls[prune_idx[0]]
        self.assertEqual(prune_argv[:6], MOD.lima_shell_prefix('mars-linux', '/'))
        self.assertEqual(prune_argv[-4:], ['mars-stale-build-prune', '/home/alice/mars-src',
                                           checkout_dir, '501'])
        self.assertEqual(prune_argv[-8:-4], ['/usr/bin/python3', '-I', '-c',
                                             MOD.GUEST_CHECKOUT_CLEANUP_SCRIPT])
        checkout_argv = calls[checkout_idx[0]]
        self.assertEqual(checkout_argv[-4:], ['mars-checkout-cleanup', '/home/alice/mars-src',
                                              checkout_dir, '501'])

        # Stale pruning is best-effort: a failed unit query or transport error
        # never blocks a fresh build and install.
        for prune in (FakeResult(3, '', 'unit_query_failed'),
                      subprocess.TimeoutExpired('limactl', 300),
                      OSError('transport error')):
            with self.subTest(prune=repr(prune)):
                calls = []
                info = MOD.build_and_install_guest_mars(
                    'mars-linux', '/repo', EXPECTED_REV, '1.94.1', '/home/alice', 501,
                    '/home/alice/mars-src', self._guest_build_runner(calls, prune=prune),
                )
                self.assertEqual(info['installed_revision'], EXPECTED_REV)
                self.assertEqual(len(self._call_index(calls, 'mars-checkout-cleanup')), 1)

        # Post-install checkout removal fails closed.
        with self.assertRaises(MOD.Refusal) as ctx:
            MOD.build_and_install_guest_mars(
                'mars-linux', '/repo', EXPECTED_REV, '1.94.1', '/home/alice', 501,
                '/home/alice/mars-src', self._guest_build_runner([], checkout_cleanup_rc=1),
            )
        self.assertIn('Failed to remove temporary guest build checkout', str(ctx.exception))

    def test_build_failure_timeout_and_interrupt_remove_checkout_only_after_confirmed_stop(self):
        cases = (
            ('nonzero', FakeResult(101, '', 'error: could not compile'), MOD.Refusal),
            ('timeout', subprocess.TimeoutExpired('limactl', 3600), subprocess.TimeoutExpired),
            ('interrupt', KeyboardInterrupt(), KeyboardInterrupt),
        )
        for name, build, expected in cases:
            for stop in (None, FakeResult(1), KeyboardInterrupt(), OSError('stop transport error'),
                         subprocess.TimeoutExpired('limactl', 120)):
                with self.subTest(case=name, stop=repr(stop)):
                    calls = []
                    with self.assertRaises(expected) as ctx:
                        MOD.build_and_install_guest_mars(
                            'mars-linux', '/repo', EXPECTED_REV, '1.94.1', '/home/alice', 501,
                            '/home/alice/mars-src',
                            self._guest_build_runner(calls, build=build, stop=stop),
                        )
                    if name == 'nonzero':
                        self.assertIn('Guest cargo build failed', str(ctx.exception))
                        self.assertIn('could not compile', str(ctx.exception))
                    build_idx = self._call_index(calls, 'cargo build --locked --release --bin mars')
                    stop_idx = self._call_index(calls, 'mars-build-unit-stop')
                    checkout_idx = self._call_index(calls, 'mars-checkout-cleanup')
                    self.assertEqual([len(build_idx), len(stop_idx), len(checkout_idx)],
                                     [1, 1, int(stop is None)])
                    self.assertLess(build_idx[0], stop_idx[0])


                    build_argv = calls[build_idx[0]]
                    label = build_argv.index('mars-macos-build')
                    build_unit = build_argv[label + 2]
                    checkout_dir = build_argv[label + 3]
                    self.assertEqual(
                        build_unit,
                        f"mars-macos-build-{checkout_dir.rsplit('/build-', 1)[1]}.scope")

                    stop_argv = calls[stop_idx[0]]
                    self.assertEqual(stop_argv[:6], MOD.lima_shell_prefix('mars-linux', '/'))
                    self.assertEqual(stop_argv[-3:], ['mars-build-unit-stop', '501', build_unit])
                    stop_script = stop_argv[stop_argv.index('-c') + 1]
                    self.assertIn('/usr/bin/systemctl --user stop -- "$2"', stop_script)
                    self.assertIn('XDG_RUNTIME_DIR="/run/user/$1"', stop_script)

                    if stop is None:
                        self.assertLess(stop_idx[0], checkout_idx[0])
                        self.assertEqual(calls[checkout_idx[0]][-2], checkout_dir)
                    self.assertFalse(any('/usr/bin/install' in argv or '/usr/bin/mv' in argv
                                         for argv in calls))

    @unittest.skipIf(os.name != 'posix', 'POSIX /bin/sh required')
    def test_checkout_cleanup_rejects_symlink_ancestors_and_unattributed_names(self):
        root = Path(self.home_dir).resolve()
        src = root / 'real' / 'mars-src'
        alias = root / 'alias'
        checkout = src / 'build-aaaaaaaaaaaa-11-deadbeef'
        checkout.mkdir(parents=True)
        src.chmod(0o700)
        alias.symlink_to(src.parent)
        backup = src / 'build-backup'
        backup.mkdir()
        (checkout / 'target').symlink_to(backup)

        def cleanup(path):
            return subprocess.run(
                [sys.executable, '-I', '-c', MOD.GUEST_CHECKOUT_CLEANUP_SCRIPT,
                 'mars-checkout-cleanup', str(path.parent), str(path), str(os.getuid())],
                capture_output=True, text=True, check=False)

        self.assertNotEqual(cleanup(alias / 'mars-src' / checkout.name).returncode, 0)
        self.assertNotEqual(cleanup(backup).returncode, 0)
        self.assertTrue(checkout.exists())
        result = cleanup(checkout)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(checkout.exists())
        self.assertTrue(backup.exists())

    @unittest.skipIf(os.name != 'posix', 'POSIX file ownership required')
    def test_checkout_cleanup_refuses_foreign_owned_file_before_unlink(self):
        src = Path(self.home_dir).resolve() / 'mars-src'
        checkout = src / 'build-aaaaaaaaaaaa-11-deadbeef'
        checkout.mkdir(parents=True)
        src.chmod(0o700)
        foreign = checkout / 'foreign.txt'
        foreign.write_text('keep')
        shim = '''
import os
from types import SimpleNamespace

real_stat = os.stat
def mixed_stat(path, **kwargs):
    result = real_stat(path, **kwargs)
    if path == 'foreign.txt':
        return SimpleNamespace(st_mode=result.st_mode, st_uid=os.geteuid() + 1)
    return result

def unexpected_unlink(*args, **kwargs):
    raise AssertionError('attempted to unlink foreign file')

os.stat = mixed_stat
os.unlink = unexpected_unlink
'''
        result = subprocess.run(
            [sys.executable, '-I', '-c', shim + MOD.GUEST_CHECKOUT_CLEANUP_SCRIPT,
             'mars-checkout-cleanup', str(src), str(checkout), str(os.getuid())],
            capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.strip(), 'unsafe_checkout_entry')
        self.assertEqual(foreign.read_text(), 'keep')

    @unittest.skipIf(os.name != 'posix', 'POSIX /bin/sh required')
    def test_stale_build_prune_script_keeps_owned_current_and_symlinked_checkouts(self):
        calls = []
        MOD.build_and_install_guest_mars(
            'mars-linux', '/repo', EXPECTED_REV, '1.94.1',
            '/home/alice', 501, '/home/alice/mars-src', self._guest_build_runner(calls),
        )
        prune_argv = calls[self._call_index(calls, 'mars-stale-build-prune')[0]]
        script = prune_argv[prune_argv.index('-c') + 1]

        root = Path(self.home_dir).resolve()
        shim = root / 'systemctl-shim'
        shim_log = root / 'systemctl-shim.log'
        shim.write_text(
            '#!/bin/sh\n'
            'printf "%s\\n" "$*" > "$SHIM_LOG"\n'
            'if [ -n "${FAKE_UNITS_FAIL:-}" ]; then exit 1; fi\n'
            'printf "%s" "$FAKE_UNITS"\n'
        )
        shim.chmod(0o755)
        local_script = script.replace("'/usr/bin/systemctl'", repr(str(shim)))
        self.assertNotEqual(local_script, script)

        src = root / 'mars-src'
        owned = src / 'build-aaaaaaaaaaaa-11-deadbeef'
        stale = src / 'build-bbbbbbbbbbbb-22-cafebabe'
        current = src / 'build-cccccccccccc-33-feedface'
        backup = src / 'build-backup'
        other = src / 'unrelated'
        outside = root / 'outside-precious'
        link = src / 'build-dddddddddddd-44-0badc0de'
        stray_file = src / 'build-eeeeeeeeeeee-55-12345678'
        for path in (owned, current, backup, other, outside):
            path.mkdir(parents=True)
        src.chmod(0o700)
        (outside / 'keep.txt').write_text('keep')
        os.symlink(outside, link)
        stray_file.write_text('not a directory')

        def make_stale():
            (stale / 'target' / 'release').mkdir(parents=True, exist_ok=True)
            (stale / 'target' / 'release' / 'mars').write_text('bin')

        def prune(units='', fail=False):
            env = dict(os.environ, SHIM_LOG=str(shim_log), FAKE_UNITS=units)
            env.pop('FAKE_UNITS_FAIL', None)
            if fail:
                env['FAKE_UNITS_FAIL'] = '1'
            return subprocess.run(
                [sys.executable, '-I', '-c', local_script, 'mars-stale-build-prune',
                 str(src), str(current), str(os.getuid())],
                capture_output=True, text=True, check=False, env=env,
            )

        def assert_survivors():
            for path in (owned, current, backup, other, outside / 'keep.txt', stray_file):
                self.assertTrue(path.exists(), path)
            self.assertTrue(link.is_symlink())

        owned_units = ('mars-macos-build-aaaaaaaaaaaa-11-deadbeef.scope loaded active running '
                       '/usr/bin/env cargo build\n')
        make_stale()
        res = prune(owned_units)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.splitlines(), [str(stale)])
        self.assertFalse(stale.exists())
        assert_survivors()
        self.assertEqual(shim_log.read_text().strip(),
                         '--user list-units mars-macos-build-* --all --no-legend --no-pager --plain')

        # An unanswerable unit query prunes nothing.
        make_stale()
        res = prune(fail=True)
        self.assertEqual(res.returncode, 3)
        self.assertIn('unit_query_failed', res.stderr)
        self.assertTrue(stale.exists())
        assert_survivors()

        # A listed build unit that cannot be attributed to a directory prunes nothing.
        res = prune('mars-macos-build-4242-deadbeef.scope loaded active running cargo\n')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('unattributable_build_unit', res.stderr)
        self.assertEqual(res.stdout, '')
        self.assertTrue(stale.exists())
        assert_survivors()

        # With no live build units every attributable directory except
        # the current checkout is pruned.
        res = prune('')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(sorted(res.stdout.splitlines()), sorted([str(owned), str(stale)]))
        self.assertFalse(stale.exists())
        self.assertFalse(owned.exists())
        for path in (current, backup, other, outside / 'keep.txt', stray_file):
            self.assertTrue(path.exists(), path)
        self.assertTrue(link.is_symlink())


@unittest.skipUnless(os.name == 'posix', 'POSIX symlinks and shell required')
class GuestRustPublicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(os.path.realpath(temp.name))
        self.toolchain_id = '1.94.1-aarch64-unknown-linux-gnu'
        self.source = self.root / 'home' / '.rustup' / 'toolchains' / self.toolchain_id
        self.sysroots = self.root / 'opt' / 'rust' / 'toolchains'
        self.published = self.sysroots / self.toolchain_id
        self.rust_bin = self.root / 'opt' / 'rust' / 'bin'
        self.sysroots.parent.parent.mkdir(mode=0o755)
        for name in ('bin', 'lib', 'libexec', 'share'):
            (self.source / name).mkdir(parents=True)
        (self.source / 'lib' / 'library').write_text('stdlib')
        for tool in ('cargo', 'rustc', 'rustdoc'):
            self._write_executable(tool)
        # Run the real publication script in scratch with the local user's
        # identity standing in for root ownership and sudo's privilege drop.
        self.script = MOD.GUEST_PUBLISH_RUST_SCRIPT
        replacements = [
            ("Path('/opt/rust/toolchains')", f'Path({str(self.sysroots)!r})'),
            ("Path('/opt/rust/bin')", f'Path({str(self.rust_bin)!r})'),
            ("'PATH=/opt/rust/bin:/usr/bin:/bin'", repr(f'PATH={self.rust_bin}:/usr/bin:/bin')),
            ('root_uid, root_gid = 0, 0', f'root_uid, root_gid = os.getuid(), {self.root.stat().st_gid}'),
            ('if path != path.parent:', f'if path != Path({str(self.root)!r}):'),
            ('user=guest_uid, ', ''),
            ('group=guest_gid, ', ''),
            ('extra_groups=[],', ''),
        ]
        if sys.platform == 'darwin':
            # Use Darwin's equivalent atomic directory exchange in the fixture.
            replacements.extend([
                ('.renameat2', '.renameatx_np'),
                ('renameat2(-100, os.fsencode(left), -100,', 'renameat2(-2, os.fsencode(left), -2,'),
            ])
        for old, _ in replacements:
            self.assertEqual(self.script.count(old), 1, old)
        for old, new in replacements:
            self.script = self.script.replace(old, new, 1)

    def _write_executable(self, name, extra_check=''):
        tool = self.source / 'bin' / name
        tool.write_text(
            '#!/bin/sh\n'
            '[ "$HOME" = /nonexistent ] && [ -z "${RUSTUP_HOME+x}" ] && [ "$1" = --version ] || exit 90\n'
            f'[ "$PATH" = {shlex.quote(f"{self.rust_bin}:/usr/bin:/bin")} ] || exit 90\n'
            + extra_check + f'printf "{name} 1.94.1\\n"\n')
        tool.chmod(0o755)

    def _publish(self):
        return subprocess.run([sys.executable, '-I', '-c', self.script, str(self.source),
                               self.toolchain_id, '1.94.1', str(os.getuid())],
                              capture_output=True, text=True, check=False)

    def test_copies_sysroot_and_links_real_executables_and_optional_components(self):
        for tool in ('rustfmt', 'cargo-fmt', 'clippy-driver', 'cargo-clippy'):
            self._write_executable(tool)
        (self.source / 'lib' / 'library').chmod(0o666)
        res = self._publish()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.rust_bin.stat().st_mode & 0o7777, 0o755)
        self.assertEqual((self.rust_bin.stat().st_uid, self.rust_bin.stat().st_gid),
                         (os.getuid(), self.root.stat().st_gid))
        self.assertEqual(self.published.stat().st_mode & 0o7777, 0o755)
        self.assertEqual((self.published.stat().st_uid, self.published.stat().st_gid),
                         (os.getuid(), self.root.stat().st_gid))
        self.assertEqual((self.published / 'lib' / 'library').read_text(), 'stdlib')
        self.assertEqual((self.published / 'lib' / 'library').stat().st_mode & 0o7777, 0o644)
        self.assertEqual(sorted(p.name for p in self.published.iterdir()),
                         ['bin', 'lib', 'libexec', 'share'])
        for tool in (p.name for p in (self.source / 'bin').iterdir()):
            target = self.published / 'bin' / tool
            self.assertEqual(os.readlink(self.rust_bin / tool), str(target))
            self.assertFalse(target.is_symlink())
            self.assertEqual(target.stat().st_mode & 0o7777, 0o755)

    def test_matching_publication_skips_copy_and_minimal_profile_links(self):
        res = self._publish()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(sorted(p.name for p in self.rust_bin.iterdir()), ['cargo', 'rustc', 'rustdoc'])
        before = [p.lstat().st_ino for p in (self.published, self.rust_bin / 'cargo')]
        res = self._publish()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([p.lstat().st_ino for p in (self.published, self.rust_bin / 'cargo')], before)

    def test_failed_isolated_installed_probe_rolls_back_fresh_publication(self):
        public_rustc = shlex.quote(str(self.rust_bin / 'rustc'))
        self._write_executable('rustc', f'[ "$0" != {public_rustc} ] || exit 91\n')
        res = self._publish()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('HOME=/nonexistent', res.stderr)
        self.assertIn('exit status 91', res.stderr)
        self.assertEqual(list(self.sysroots.iterdir()), [])
        self.assertEqual(list(self.rust_bin.iterdir()), [])

    @unittest.skipUnless(sys.platform in ('darwin', 'linux'), 'Atomic directory exchange required')
    def test_component_change_swaps_the_sysroot_and_rolls_back_on_failure(self):
        res = self._publish()
        self.assertEqual(res.returncode, 0, res.stderr)
        previous_inode = self.published.stat().st_ino
        self._write_executable('rustfmt')
        public_rustc = shlex.quote(str(self.rust_bin / 'rustc'))
        self._write_executable('rustc', f'[ "$0" != {public_rustc} ] || exit 91\n')
        res = self._publish()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('exit status 91', res.stderr)
        self.assertEqual(self.published.stat().st_ino, previous_inode)
        self.assertFalse(os.path.lexists(self.rust_bin / 'rustfmt'))

        self._write_executable('rustc')
        res = self._publish()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotEqual(self.published.stat().st_ino, previous_inode)
        self.assertEqual((self.rust_bin / 'rustfmt').resolve(), self.published / 'bin' / 'rustfmt')
        self.assertEqual(list(self.sysroots.iterdir()), [self.published])

    @unittest.skipUnless(sys.platform in ('darwin', 'linux'), 'Atomic directory exchange required')
    def test_component_manifest_changes_republish_without_tool_or_version_changes(self):
        res = self._publish()
        self.assertEqual(res.returncode, 0, res.stderr)
        manifest = Path('lib/rustlib/components')
        (self.source / manifest).parent.mkdir()
        for contents in ('rust-std-aarch64-unknown-linux-gnu\n', 'rust-std-wasm32-unknown-unknown\n', None):
            with self.subTest(contents=contents):
                previous_inode = self.published.stat().st_ino
                if contents is None:
                    (self.source / manifest).unlink()
                else:
                    (self.source / manifest).write_text(contents)
                res = self._publish()
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertNotEqual(self.published.stat().st_ino, previous_inode)
                if contents is None:
                    self.assertFalse((self.published / manifest).exists())
                else:
                    self.assertEqual((self.published / manifest).read_text(), contents)

    def _prepare_failed_update(self):
        res = self._publish()
        self.assertEqual(res.returncode, 0, res.stderr)
        self._write_executable('rustfmt')
        self._write_executable('cargo-clippy')
        public_rustc = shlex.quote(str(self.rust_bin / 'rustc'))
        self._write_executable('rustc', f'[ "$0" != {public_rustc} ] || exit 91\n')
        return self.published.stat().st_ino

    @unittest.skipUnless(sys.platform in ('darwin', 'linux'), 'Atomic directory exchange required')
    def test_link_restore_failure_still_restores_other_links_and_old_sysroot(self):
        previous_inode = self._prepare_failed_update()
        self.script = self.script.replace(
            'def set_link(tool, target, staging):\n',
            'def set_link(tool, target, staging):\n'
            "    if tool == 'cargo-clippy' and target is None:\n"
            "        raise OSError('injected link restore failure')\n", 1)
        res = self._publish()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('injected link restore failure', res.stderr)
        self.assertTrue((self.rust_bin / 'cargo-clippy').is_symlink())
        self.assertFalse(os.path.lexists(self.rust_bin / 'rustfmt'))
        self.assertEqual(self.published.stat().st_ino, previous_inode)

    @unittest.skipUnless(sys.platform in ('darwin', 'linux'), 'Atomic directory exchange required')
    def test_sysroot_restore_failure_retains_the_old_sysroot_for_recovery(self):
        previous_inode = self._prepare_failed_update()
        self.script = self.script.replace(
            'def exchange(left, right):\n',
            'def exchange(left, right):\n'
            "    if not (left / 'bin' / 'rustfmt').exists():\n"
            "        raise OSError('injected sysroot restore failure')\n", 1)
        res = self._publish()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('injected sysroot restore failure', res.stderr)
        retained, = self.sysroots.glob('.rust-*/sysroot')
        self.assertIn(f'previous sysroot retained at {retained}', res.stderr)
        self.assertEqual(retained.stat().st_ino, previous_inode)
        self.assertFalse(os.path.lexists(self.rust_bin / 'rustfmt'))

    def test_refuses_to_overwrite_an_unmanaged_executable(self):
        self.rust_bin.parent.mkdir(mode=0o755)
        self.rust_bin.mkdir(mode=0o755)
        cargo = self.rust_bin / 'cargo'
        cargo.write_text('existing installation')
        res = self._publish()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('refusing to replace unmanaged Rust executable', res.stderr)
        self.assertEqual(cargo.read_text(), 'existing installation')
        self.assertEqual(list(self.sysroots.iterdir()), [])

    def test_rejects_symlinked_source_ancestor_or_sysroot_content(self):
        original = self.source.with_name('original')
        self.source.rename(original)
        self.source.symlink_to(original, target_is_directory=True)
        res = self._publish()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('open_directory', res.stderr)
        self.assertFalse(self.sysroots.exists())

        self.source.unlink()
        original.rename(self.source)
        (self.source / 'lib' / 'alias').symlink_to('/nonexistent')
        res = self._publish()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('unsafe Rust sysroot entry: alias', res.stderr)
        self.assertEqual(list(self.sysroots.iterdir()), [])
        self.assertEqual(list(self.rust_bin.iterdir()), [])


class VmNameSelectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home_dir = self.temp.name

    def _run_cli(self, argv, runner=None, which=None, env=None):
        out = io.StringIO()
        err = io.StringIO()
        rc = MOD.main(
            argv,
            run=runner or (lambda *a, **kw: FakeResult(0, '')),
            which=which or (lambda name: f'/opt/homebrew/bin/{name}'),
            lock_manager=lambda *_a, **_kw: contextlib.nullcontext(),
            env={} if env is None else env,
            stdout=out,
            stderr=err,
        )
        return rc, out.getvalue(), err.getvalue()

    def test_plan_defaults_to_mars_runtime_and_honors_env_and_flag(self):
        rc, out, err = self._run_cli(['--home-dir', self.home_dir, '--plan'])
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['vm'], 'mars-runtime')

        rc, out, err = self._run_cli(
            ['--home-dir', self.home_dir, '--plan'],
            env={'MARS_LIMA_VM': 'mars-linux'},
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['vm'], 'mars-linux')

        # Explicit --vm takes precedence over MARS_LIMA_VM.
        rc, out, err = self._run_cli(
            ['--vm', 'custom-vm', '--home-dir', self.home_dir, '--plan'],
            env={'MARS_LIMA_VM': 'mars-linux'},
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['vm'], 'custom-vm')

        # Invalid MARS_LIMA_VM fails closed.
        rc, _out, err = self._run_cli(
            ['--home-dir', self.home_dir, '--plan'],
            env={'MARS_LIMA_VM': 'bad vm!'},
        )
        self.assertEqual(rc, 1)
        self.assertIn('Lima VM name', err)

    def test_check_falls_back_to_existing_mars_linux_unless_mars_runtime_or_explicit(self):
        # Neither exists -> mars-runtime
        rc, out, err = self._run_cli(
            ['--home-dir', self.home_dir, '--check'],
            runner=lambda argv, **kw: FakeResult(0, ''),
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report['vm'], 'mars-runtime')
        self.assertFalse(report['vm_exists'])

        # Only mars-linux exists -> falls back to mars-linux
        rc, out, err = self._run_cli(
            ['--home-dir', self.home_dir, '--check'],
            runner=lambda argv, **kw: FakeResult(0, 'mars-linux\n'),
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report['vm'], 'mars-linux')
        self.assertTrue(report['vm_exists'])

        # Both exist -> prefers mars-runtime
        rc, out, err = self._run_cli(
            ['--home-dir', self.home_dir, '--check'],
            runner=lambda argv, **kw: FakeResult(0, 'mars-linux\nmars-runtime\n'),
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report['vm'], 'mars-runtime')
        self.assertTrue(report['vm_exists'])

        # Explicit --vm mars-runtime never falls back to mars-linux
        rc, out, err = self._run_cli(
            ['--vm', 'mars-runtime', '--home-dir', self.home_dir, '--check'],
            runner=lambda argv, **kw: FakeResult(0, 'mars-linux\n'),
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report['vm'], 'mars-runtime')
        self.assertFalse(report['vm_exists'])

        # Explicit MARS_LIMA_VM=mars-linux selects mars-linux even when both exist
        rc, out, err = self._run_cli(
            ['--home-dir', self.home_dir, '--check'],
            runner=lambda argv, **kw: FakeResult(0, 'mars-linux\nmars-runtime\n'),
            env={'MARS_LIMA_VM': 'mars-linux'},
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report['vm'], 'mars-linux')
        self.assertTrue(report['vm_exists'])


if __name__ == '__main__':
    unittest.main()
