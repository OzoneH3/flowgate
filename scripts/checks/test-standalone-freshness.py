"""Simulate user edits during standalone staging and immediately before quiesce."""
from copy import deepcopy
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import sqlite3
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
release = runpy.run_path(str(ROOT / 'deployment/standalone/release.py'))
scope = release['install'].__globals__
OLD = '0.1.0-aaaaaaaaaaaa'
NEW = '0.1.0-bbbbbbbbbbbb'



class StateFreshness(unittest.TestCase):
    def setUp(self):
        (ROOT / '.workspace').mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=ROOT / '.workspace')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.payload = self.root / 'payload'
        (self.payload / 'backend').mkdir(parents=True)
        for name in ('flowgate', 'release.py', 'install-monitoring.py'):
            (self.payload / 'backend' / name).write_text(name)
        self.before = {
            'generation': 'legacy',
            'build': {'source': 'a' * 40, 'executable_sha256': 'a' * 64, 'modified': False},
            'rules': [{'id': 'rule', 'version': 1}],
            'protection': {'id': 'active-id', 'state': 'active', 'desired_mode': 'both'},
            'traffic_monitor': {'state': 'active', 'generation': 'collector-1'},
            'network_zones': {'model': 'automatic-peer-v1', 'local_prefixes': ['10.0.0.0/8']},
        }
        self.state = deepcopy(self.before)
        self.shape = {'status': 'Disabled', 'enabled': False}
        self.checks = {'enabled': True, 'revision': '1'}
        self.operations = []
        self.host = Mock()
        self.host.api.side_effect = self.request
        self.host_installer = Mock(side_effect=self.install_backend)
        self.api = {
            'api_inventory': lambda response: sorted(
                (rule['id'], rule['version']) for rule in response['rules']
            ),
            'install_locked': self.host_installer,
            'RollbackComplete': type('RollbackComplete', (RuntimeError,), {}),
            'DROPIN': str(self.root / 'dropin.conf'),
        }
        self.change = lambda: None
        self.change_before_quiesce = lambda: None
        self.base = self.root / 'lib'
        self.data = self.root / 'data'
        self.etc = self.root / 'etc'
        self.pending = self.data / 'standalone-pending.json'
        self.old = self.base / 'releases' / OLD
        self.old.mkdir(parents=True)
        (self.base / 'current').symlink_to(self.old)
        self.data.mkdir(mode=0o700)
        self.save_intent('both')
        self.old_manifest = {'source': 'a' * 40,
                             'files': {name: 'a' * 64 for name in ('flowgate', *release['UNITS'])}}
        self.running = True
        self.host.daemon_pids.side_effect = lambda: [40] if self.running else []
        self.api.update(previous_release_for_path=Mock(return_value=self.old_manifest),
                        wait_api=lambda host: (40, deepcopy(self.state)),
                        restart_unchanged=self.restart_unchanged,
                        reset_failed_units=Mock(), wait_monitoring=self.wait_monitoring,
                        rule_inventory=Mock(return_value=[('rule', 1)]),
                        rollback=self.rollback)
        self.cleaned = Mock(side_effect=self.cleanup)

        def directory(path):
            path.mkdir(exist_ok=True, parents=True)
            return path

        def receipt(path, value):
            directory(path.parent)
            path.write_text(json.dumps(value))

        def atomic(path, data, mode=0o600):
            directory(path.parent)
            path.write_bytes(data)

        patcher = patch.dict(scope,
            BASE=self.base, DATA=self.data, ETC=self.etc, SHAPING=self.etc / 'shaping.json',
            TOOLS=self.root / 'tools', cleanup=self.cleaned,
            FILES={'flowgate-ui': str(self.root / 'bin/flowgate-ui')},
            module=lambda path: self.api, preflight=self.preflight,
            secure_directory=directory, digest=lambda path: 'a' * 64,
            secure_file=lambda path: path, read_record=lambda path: json.loads(path.read_text()),
            desktop=Mock(), immutable_tree=lambda *args: self.change(),
            atomic=atomic, write_record=receipt, fsync_dir=Mock(),
            owned_journal=lambda: False,
            check_mode=lambda api, host, state, selected: state['protection']['desired_mode'] == selected,
        )
        patcher.start()
        self.api['TOOLS'] = scope['FILES']
        self.host.run.side_effect = self.run_host
        receipt(self.data / 'standalone.json', {'release': OLD})
        self.addCleanup(patcher.stop)
        stat = Path.stat

        def stat_with_privileged_state(path, *args, **kwargs):
            value = stat(path, *args, **kwargs)
            if path == self.data:
                return SimpleNamespace(st_uid=0, st_mode=value.st_mode)
            return value

        owner = patch.object(Path, 'stat', stat_with_privileged_state)
        owner.start()
        self.addCleanup(owner.stop)

    def request(self, operation='list', **fields):
        self.operations.append(operation)
        if operation == 'upload-status':
            return 1, {'upload_shaping': deepcopy(self.shape)}
        if operation == 'connection-check-status':
            return 1, {'connection_checks': deepcopy(self.checks)}
        if operation == 'protection-stop':
            # The real predecessor accepts repeated Stop with the same ID.
            self.assertEqual(fields['protection_id'], self.state['protection']['id'])
            self.state['protection'].update(state='stopped', desired_mode='monitoring')
            self.save_intent('monitoring')
        if operation == 'protection-start':
            self.assertEqual(fields['protection_id'], self.state['protection']['id'])
            self.assertTrue(self.pending.exists())
            self.state['protection'] = {'id': 'restored-id', 'state': 'active',
                                        'desired_mode': fields['profile'], 'request_id': fields['request_id']}
            self.save_intent(fields['profile'])
        if operation == 'traffic-start':
            self.state['traffic_monitor'] = {'state': 'active', 'generation': 'restarted'}
        return 1, deepcopy(self.state)

    def preflight(self, *_, updating=False):
        collector = self.before['traffic_monitor']['state']
        data = (self.host, (self.old, self.old_manifest), deepcopy(self.before),
                self.before['protection']['desired_mode'], collector, {}, 1000, '/home/test/.config')
        if 'verify_before_switch' in scope:
            shape = release['shaping_status'](self.host, self.before['generation'], retiring=updating)
            return (*data, release['saved_settings'](self.host, self.before, shape=shape))
        return data

    def install_backend(self, host, path, stamp, *, verify_extra, before_quiesce=None, snapshot_ready, **kwargs):
        self.change_before_quiesce()
        if before_quiesce:
            before_quiesce()
        self.operations.append('systemctl-stop')
        snapshot_ready()
        self.state['generation'] = 'new-release'
        verify_extra(deepcopy(self.state))

    def install(self, operation='install', manifest=None):
        return release['install'](
            SimpleNamespace(operation=operation, desktop_config=None, import_preferences=None, sha256='d' * 64),
            self.payload, manifest or {'release': NEW, 'version': '0.1.0', 'files': {}}, {'files': {}},
        )

    def save_intent(self, mode):
        src = self.data / 'next-intent'
        src.write_text(json.dumps({'schema': 1, 'mode': mode}))
        src.chmod(0o600)
        src.replace(self.data / 'protection.json')

    def cleanup(self, *args):
        self.operations.append('cleanup')
        self.running = False
        self.state['protection'].update(state='stopped', desired_mode='monitoring')

    def run_host(self, *args):
        self.operations.append(args)
        if args == ('systemctl', 'start', 'flowgate.service'):
            self.running = True

    def wait_monitoring(self, host, manifest, rules):
        self.assertTrue(self.running)
        self.assertEqual(manifest, self.old_manifest)
        self.assertEqual(rules, [('rule', 1)])
        self.assertEqual(self.state['protection']['desired_mode'], 'monitoring')
        return self.state

    def restart_unchanged(self, host, base, data, previous):
        self.assertFalse(self.running)
        self.assertEqual(previous, (self.old, self.old_manifest))
        self.operations.append('restart-unchanged')
        self.running = True
        return self.wait_monitoring(host, previous[1], [('rule', 1)])

    def rollback(self, host, backup, data, base, previous, snapshot, enabled):
        self.assertFalse(self.running)
        self.assertIn('cleanup', self.operations)
        self.operations.append('rollback')
        (self.base / 'current').unlink()
        (self.base / 'current').symlink_to(self.old)
        self.running = True
        self.wait_monitoring(host, previous[1], [('rule', 1)])

    def stopped_collector(self):
        self.state['traffic_monitor'] = {'state': 'stopped', 'generation': 'collector-2'}

    def assert_refused(self, reason, *, protection_stopped=False):
        try:
            self.install()
        except RuntimeError as exc:
            self.assertRegex(str(exc), reason)
        else:
            self.fail(f'Install accepted changed state. Operations: {self.operations}')
        self.assertEqual('protection-stop' in self.operations, protection_stopped)
        self.assertNotIn('systemctl-stop', self.operations)
        self.assertNotIn('traffic-start', self.operations)
        self.assertFalse((self.data / 'standalone-pending.json').exists())

    def interrupt_first_install(self, entry='rescue'):
        (self.data / 'standalone.json').unlink()
        (self.data / 'protection.json').unlink()
        (self.base / 'current').unlink()
        self.running = False
        self.state['protection'].update(state='stopped', desired_mode='monitoring')
        self.state['traffic_monitor'] = {'state': 'stopped'}
        self.fresh = (self.host, None, None, 'monitoring', None, {}, 1000, '/home/test/.config', None)
        self.tools = scope['TOOLS']
        self.tools.mkdir()
        self.target = self.base / 'releases' / NEW
        self.receipt = self.data / 'release-receipts' / (NEW + '.json')
        (self.base / 'gui' / NEW).mkdir(parents=True)
        (self.data / 'rules.db').write_bytes(b'retained')
        original = scope['atomic']

        def interrupt(path, data, mode=0o600):
            if path == self.tools / entry:
                raise KeyboardInterrupt
            original(path, data, mode)
            path.chmod(mode)

        scope.update(preflight=Mock(return_value=self.fresh), check_directory=Mock(),
                     existing=lambda path: path.is_relative_to(self.root) and release['existing'](path),
                     digest=lambda path: hashlib.sha256(path.read_bytes()).hexdigest())
        if entry is None:
            self.host_installer.side_effect = RuntimeError('preparation refused')
            with self.assertRaisesRegex(RuntimeError, 'preparation refused'):
                self.install()
            return
        with patch.dict(scope, atomic=interrupt), self.assertRaises(KeyboardInterrupt):
            self.install()
        self.assertEqual(self.pending.read_bytes(), self.receipt.read_bytes())
        self.host_installer.assert_not_called()
        return json.loads(self.pending.read_bytes())

    def test_caught_preparation_failure_does_not_pin_a_new_attempt(self):
        self.interrupt_first_install(None)
        self.assertFalse(self.pending.exists())
        self.assertTrue(self.receipt.exists())
        self.assertEqual((self.data / 'rules.db').read_bytes(), b'retained')
        self.host_installer.side_effect = self.install_backend
        self.install(manifest={'release': '0.1.0-cccccccccccc', 'files': {}})
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.host_installer.call_count, 2)

    def test_prior_preparation_refusal_does_not_strand_later_cutover(self):
        self.interrupt_first_install(None)
        first = json.loads(self.receipt.read_bytes())
        first['files'] = dict(first['rescue'])
        self.receipt.write_text(json.dumps(first))
        second = '0.1.0-cccccccccccc'
        def interrupt(host, path, stamp, *, before_quiesce, **kwargs):
            before_quiesce()
            raise KeyboardInterrupt
        self.host_installer.side_effect = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.install(manifest={'release': second, 'files': {}})
        record = json.loads(self.pending.read_bytes())
        self.assertEqual(record['phase'], 'snapshotting')
        target = self.base / 'releases' / second
        target.mkdir()
        (target / 'manifest.json').write_text('{}')
        self.api['previous_release_for_path'].return_value = {'release': second, 'files': {}}
        self.api['flowgate_tables'] = Mock(return_value=[])
        with self.assertRaisesRegex(RuntimeError, 'without --purge'):
            self.recover()
        verify = release['verify_first_cutover']
        verify(self.api, self.host, record, removing=True)
        self.receipt.write_text(json.dumps(dict(first, phase='complete')))
        with self.assertRaisesRegex(RuntimeError, 'Unexpected retained'):
            verify(self.api, self.host, record, removing=True)
        self.receipt.write_text(json.dumps(first))
        (self.base / 'rescue' / NEW / 'flowgate').write_bytes(b'changed')
        with self.assertRaisesRegex(RuntimeError, 'Retained rescue differs'):
            verify(self.api, self.host, record, removing=True)
        self.assertEqual(json.loads(self.pending.read_bytes()), record)
        self.cleaned.assert_not_called()

    def test_first_install_retry_keeps_intent_and_reuses_original_stamp(self):
        record = self.interrupt_first_install()
        for _ in range(2):
            with self.assertRaisesRegex(RuntimeError, NEW):
                self.install(manifest={'release': '0.1.0-cccccccccccc', 'files': {}})
            with self.assertRaisesRegex(RuntimeError, 'Retry install'):
                self.recover()
            self.assertFalse(self.target.exists())
            self.assertFalse((self.tools / 'rescue').exists())
            self.assertEqual(self.pending.read_bytes(), self.receipt.read_bytes())
        self.install('preflight')
        self.host_installer.side_effect = RuntimeError('preparation failed')
        with self.assertRaisesRegex(RuntimeError, 'preparation failed'):
            self.install()
        self.assertEqual(self.pending.read_bytes(), self.receipt.read_bytes())
        self.host_installer.side_effect = self.install_backend
        self.install()
        self.assertEqual(self.host_installer.call_args.args[2], record['stamp'])
        self.assertEqual(json.loads((self.data / 'standalone.json').read_bytes()), {**record, 'phase': 'complete'})
        self.assertFalse(self.pending.exists())
        self.assertEqual((self.data / 'rules.db').read_bytes(), b'retained')
        self.assertNotIn('protection-start', self.operations)

    def test_first_install_retry_after_legacy_manifest_lookup(self):
        record = self.interrupt_first_install('rescue-release.py')
        record.pop('archive_sha256')
        for path in (self.pending, self.receipt):
            path.write_text(json.dumps(record))
        self.target.mkdir()
        self.install('preflight')
        self.assertTrue(self.target.exists())
        self.install()
        self.assertEqual(self.host_installer.call_args.args[2], record['stamp'])
        self.assertFalse(self.pending.exists())

    def test_first_install_retry_refuses_ambiguous_evidence(self):
        record = self.interrupt_first_install()
        original = self.pending.read_bytes()
        for change in ({'archive_sha256': 'e' * 64}, {'previous': OLD}, {'uid': 1001},
                       {'desktop_config': '/other'}, {'files': {'extra': 'a' * 64}},
                       {'phase': 'snapshotting'}, {'stamp': '../elsewhere'}):
            with self.subTest(change=change):
                for path in (self.pending, self.receipt):
                    path.write_text(json.dumps({**record, **change}))
                with self.assertRaises(RuntimeError):
                    self.install()
                self.assertEqual(json.loads(self.pending.read_bytes()), {**record, **change})
        self.pending.write_bytes(original)
        with self.assertRaises(RuntimeError):
            self.install()
        self.receipt.write_bytes(original)
        backup = release['recovery_backup'](record)
        backup.mkdir(parents=True)
        self.target.mkdir()
        for path in (backup / 'rollback-files.json', self.target / 'foreign',
                     self.tools / 'rescue', self.tools / 'rescue-release.py',
                     self.base / 'rescue' / NEW / 'flowgate'):
            with self.subTest(path=path):
                path.write_bytes(b'changed')
                with self.assertRaises(RuntimeError):
                    self.install()
                self.assertEqual(path.read_bytes(), b'changed')
                self.assertEqual(self.pending.read_bytes(), original)
                self.assertTrue(backup.exists())
                self.assertTrue(self.target.exists())
                path.unlink()
        self.host_installer.assert_not_called()
        self.cleaned.assert_not_called()

    def test_update_verified_current_skips_activation(self):
        identity = {'release': OLD, 'version': '0.1.0', 'source': 'a' * 40, 'files': self.old_manifest['files']}
        self.old_manifest.update(identity)
        gui = self.base / 'gui' / OLD
        gui.mkdir(parents=True)
        receipt = self.data / 'standalone.json'
        receipt.write_text(json.dumps({'phase': 'complete', 'release': OLD, 'gui': {},
                                       'files': self.old_manifest['files']}))
        before = receipt.read_bytes()
        with patch.dict(scope, immutable_tree=release['immutable_tree']):
            self.assertEqual(self.install('update', identity), 10)
            (gui / 'unexpected').touch()
            with self.assertRaisesRegex(RuntimeError, 'Immutable payload differs'):
                self.install('update', identity)
        self.host_installer.assert_not_called()
        scope['desktop'].assert_not_called()
        self.assertEqual(self.state, self.before)
        self.assertEqual(receipt.read_bytes(), before)
        self.assertFalse(self.pending.exists())

        with self.assertRaisesRegex(RuntimeError, 'already installed'):
            self.install('install', identity)
        with self.assertRaisesRegex(RuntimeError, 'identity or receipt differs'):
            self.install('update', {**identity, 'source': 'a' * 12 + 'b' * 28})
        receipt.write_text(json.dumps({**json.loads(before), 'phase': 'preparing'}))
        with self.assertRaisesRegex(RuntimeError, 'identity or receipt differs'):
            self.install('update', identity)
        self.pending.write_text('{}')
        with self.assertRaisesRegex(RuntimeError, 'interrupted update'):
            self.install('update', identity)
        self.host_installer.assert_not_called()

    def test_collector_stop_during_staging_is_not_overwritten(self):
        self.change = self.stopped_collector
        self.assert_refused('collector changed')
        self.assertEqual(self.state['traffic_monitor']['state'], 'stopped')

    def test_shaping_configured_during_staging_refuses_before_stop(self):
        def enable_shaping():
            self.shape.update(status='Applying', enabled=True, upload_budget_bits_per_second=32_000_000)

        self.change = enable_shaping
        self.assert_refused('shaping changed')

    def active_shaping(self):
        self.shape = dict(status='Partial', enabled=True, deployment_mode='host-trial', interface='test0',
                          configured_caps=[dict(uid=1000, application='fixture', bits_per_second=0,
                                                traffic_priority='high')],
                          upload_budget_bits_per_second=0, download_budget_bits_per_second=0,
                          kernel={'status': 'Partial'}, version=12, applied_version=12,
                          verification='fresh', coverage_snapshot_expired=False)
        self.owner = 'b' * 32
        ownership = patch.dict(scope, owned_journal=lambda: bool(self.owner), check_directory=Mock(),
                               shaping_owner=lambda interface, pid=None: self.owner)
        ownership.start()
        self.addCleanup(ownership.stop)
        self.old_manifest['release'] = OLD
        self.old_manifest['files'].update(dict.fromkeys(release['SHAPING_HELPERS'], 'a' * 64))

    def write_preferences(self, database):
        database.parent.mkdir(parents=True, exist_ok=True)
        config = dict(enabled=self.shape['enabled'], caps=self.shape['configured_caps'])
        config.update({key: self.shape[key] for key in release['SHAPING_BUDGETS'] if self.shape[key]})
        with closing(sqlite3.connect(database)) as db:
            db.execute('CREATE TABLE shaping_preferences (id INTEGER PRIMARY KEY, document TEXT)')
            db.execute('INSERT INTO shaping_preferences VALUES (1, ?)', (json.dumps(config),))
            db.commit()

    def test_priority_only_upgrade_releases_only_old_controller_and_restores_both(self):
        self.active_shaping()
        def quiesced(host, path, stamp, *, verify_extra, before_quiesce, snapshot_ready, **kwargs):
            before_quiesce()
            self.running = False
            backup = release['recovery_backup'](json.loads(self.pending.read_text()))
            self.write_preferences(backup / 'rules.db')
            snapshot_ready()
            self.assertFalse(self.owner)
            self.running = True
            self.owner = 'c' * 32
            self.shape.update(version=1, applied_version=1, status='Active')
            self.state['generation'] = 'new-release'
            verify_extra(deepcopy(self.state))

        def controller(*args):
            self.assertFalse(self.running)
            self.assertEqual(args[3], str(self.old / 'controller.py'))
            self.assertIn('--cleanup-only', args)
            self.assertEqual(args[args.index('--interface') + 1], 'test0')
            self.owner = None
            return '{"stopped":true}'

        self.host.run.side_effect = controller
        self.host_installer.side_effect = quiesced
        self.install('update')
        self.host.run.assert_called_once()
        self.assertIn('protection-start', self.operations)
        self.assertEqual(self.state['protection']['desired_mode'], 'both')
        self.assertNotIn('upload-configure', self.operations)
        self.assertFalse(self.pending.exists())

    def failed_controller(self):
        self.active_shaping()
        self.owner = None
        self.shape.pop('kernel')
        self.shape.pop('verification')
        self.shape.update(status='Unsupported', last_error='controller exited')
        directory = self.data / 'upload-experiment'
        directory.mkdir(mode=0o700)
        lock = directory / 'lock'
        lock.touch(mode=0o600)
        return lock

    def test_update_retired_controller_needs_verified_successor(self):
        self.failed_controller()
        def replace(host, path, stamp, *, verify_extra, before_quiesce, snapshot_ready, **kwargs):
            before_quiesce()
            self.running = False
            backup = release['recovery_backup'](json.loads(self.pending.read_text()))
            self.write_preferences(backup / 'rules.db')
            snapshot_ready()
            self.running = True
            self.owner = 'c' * 32
            self.state['generation'] = 'new-release'
            self.shape.update(version=1, applied_version=1, verification='fresh',
                              status='Partial', kernel={'status': 'Active'})
            verify_extra(deepcopy(self.state))
        self.host_installer.side_effect = replace
        with patch.object(scope['socket'], 'if_nametoindex', return_value=6):
            self.install('update')
        self.host.run.assert_not_called()
        self.assertNotIn('upload-configure', self.operations)
        self.assertEqual(self.state['protection']['desired_mode'], 'both')
        self.assertFalse(self.pending.exists())

    def test_no_idle_exception_for_startup_or_unsettled_ownership(self):
        lock = self.failed_controller()
        status = release['shaping_status']
        with self.assertRaisesRegex(RuntimeError, 'working controller'):
            status(self.host, 'new', retiring=True, starting=True)
        with self.assertRaisesRegex(RuntimeError, 'working controller'):
            status(self.host, 'old')
        for change in (dict(applied_version=0), dict(enabled=False), dict(interface_pending=True),
                       dict(recovering=True), dict(kernel={}), dict(deployment_mode='automatic'),
                       dict(verification='stale'), dict(last_error='')):
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'working controller'):
                release['settled_shaping']({**self.shape, **change}, 1, retiring=True)
        with lock.open('rb') as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with self.assertRaisesRegex(RuntimeError, 'still holds'):
                status(self.host, 'old', retiring=True)
        self.owner = 'b' * 32
        with self.assertRaisesRegex(RuntimeError, 'ownership state'):
            status(self.host, 'old', retiring=True)
        self.owner = None
        lock.with_name('owner.new').touch()
        with self.assertRaisesRegex(RuntimeError, 'ownership state'):
            status(self.host, 'old', retiring=True)
        self.assertNotIn('protection-stop', self.operations)

    def test_idle_controller_cannot_adopt_journal_after_shutdown(self):
        self.failed_controller()
        def unexpected(host, path, stamp, *, before_quiesce, snapshot_ready, **kwargs):
            before_quiesce()
            self.running = False
            backup = release['recovery_backup'](json.loads(self.pending.read_text()))
            self.write_preferences(backup / 'rules.db')
            self.owner = 'b' * 32
            snapshot_ready()
        self.host_installer.side_effect = unexpected
        with patch.object(scope['socket'], 'if_nametoindex', return_value=6):
            with self.assertRaisesRegex(RuntimeError, 'ownership state'):
                self.install('update')
        self.host.run.assert_not_called()
        self.assertEqual(self.owner, 'b' * 32)

    def test_replacement_must_restore_failed_controllers_exact_policy(self):
        self.failed_controller()
        with patch.object(scope['socket'], 'if_nametoindex', return_value=6):
            shape = release['shaping_status'](self.host, 'old', retiring=True)
            saved = release['saved_settings'](self.host, self.before, shape=shape)
            with self.assertRaisesRegex(RuntimeError, 'working controller'):
                release['verify_saved_settings'](self.host, saved, self.state)
            self.owner = 'c' * 32
            self.shape.update(status='Active', kernel={'status': 'Active'}, verification='fresh')
            self.shape['configured_caps'][0]['traffic_priority'] = 'low'
            with self.assertRaisesRegex(RuntimeError, 'Saved shaping differs'):
                release['verify_saved_settings'](self.host, saved, self.state)

    def test_idle_controller_adapter_replacement_refuses_before_stop(self):
        self.failed_controller()
        with patch.object(scope['socket'], 'if_nametoindex', side_effect=[6, 9]):
            with self.assertRaisesRegex(RuntimeError, 'shaping changed'):
                self.install('update')
        self.assertNotIn('protection-stop', self.operations)
        self.assertNotIn('systemctl-stop', self.operations)

    def test_shaping_version_change_and_replaced_controller_refuse_before_stop(self):
        self.active_shaping()
        self.change = lambda: self.shape.update(version=13, applied_version=13)
        self.assert_refused('shaping changed')
        self.change = lambda: setattr(self, 'owner', 'd' * 32)
        self.assert_refused('shaping changed')
        self.host.run.assert_not_called()

    def test_interface_edit_before_quiesce_preserves_edit_and_restores_protection(self):
        self.active_shaping()
        self.etc.mkdir()
        override = self.etc / 'shaping.json'
        override.write_text('{"interface":"test0"}')
        self.change_before_quiesce = lambda: override.write_text('{"interface":"other"}')
        self.assert_refused('interface differs', protection_stopped=True)
        self.assertEqual(self.state['protection']['desired_mode'], 'both')
        self.assertEqual(json.loads(override.read_text())['interface'], 'other')

    def test_automatic_restart_waits_for_discovery_and_fresh_observation(self):
        self.active_shaping()
        self.shape.update(deployment_mode='automatic')
        replies = [dict(self.shape, interface_pending=True, status='Unsupported'),
                   dict(self.shape, status='Applying', applied_version=0),
                   dict(self.shape, verification='stale'), self.shape]
        self.host.api.side_effect = [(1, dict(upload_shaping=item)) for item in replies]
        with patch.object(scope['time'], 'sleep') as pause:
            result = release['shaping_status'](self.host, 'new-release', starting=True)
        self.assertEqual(pause.call_count, 3)
        self.assertEqual(result['owner_token'], self.owner)
        self.assertTrue(all(call.kwargs['generation'] == 'new-release' for call in self.host.api.call_args_list))

    def test_scoped_limits_and_budgets_are_checked_against_saved_database(self):
        self.active_shaping()
        self.shape.update(upload_budget_bits_per_second=20_000_000, download_budget_bits_per_second=30_000_000)
        self.shape['configured_caps'][0].update(scope='local', download_bits_per_second=6_000_000)
        db = self.data / 'rules.db'
        self.write_preferences(db)
        verify = release['verify_shaping_preferences']
        verify(db, self.shape)
        for key in release['SHAPING_BUDGETS']:
            with self.assertRaisesRegex(RuntimeError, 'Saved shaping policy differs'):
                verify(db, {**self.shape, key: 0})
        self.shape['configured_caps'][0]['scope'] = 'internet'
        with self.assertRaisesRegex(RuntimeError, 'Saved shaping policy differs'):
            verify(db, self.shape)

    def test_unrelated_or_unsettled_journals_cannot_be_adopted(self):
        with patch.dict(scope, owned_journal=lambda: True):
            with self.assertRaisesRegex(RuntimeError, 'Retained shaping'):
                self.install('update')
        self.active_shaping()
        self.owner = None
        with self.assertRaisesRegex(RuntimeError, 'missing its ownership'):
            self.install('update')
        for change in (dict(verification='stale'), dict(applied_version=11), dict(coverage_snapshot_expired=True),
                       dict(kernel={'status': 'Partial', 'fault': 'ownership changed'})):
            self.assertIsNone(release['settled_shaping']({**self.shape, **change}, 1))
        self.assertNotIn('protection-stop', self.operations)

    def test_journal_requires_this_boot_interface_and_a_lock_held_by_a_daemon_child(self):
        state = self.data / 'upload-experiment'
        state.mkdir(mode=0o700)
        path = state / 'owner.json'
        token = 'a' * 32
        owner = dict(schema=1, token=token, pin='/sys/fs/bpf/fg-m1-' + token,
                     boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                     netns=os.readlink('/proc/self/ns/net'), interface='lo',
                     ifindex=socket.if_nametoindex('lo'), pending_setup=False)
        path.touch(mode=0o600)
        status = Path.stat

        def root_controller(path, *args, **kwargs):
            if path == Path('/proc') / str(os.getpid()):
                return SimpleNamespace(st_uid=0)
            return status(path, *args, **kwargs)

        with patch.dict(scope, check_directory=Mock()), (state / 'lock').open('w') as lock:
            for change in (dict(schema=True), dict(boot_id='prior'), dict(ifindex=-1), dict(ifindex=True), dict(netns='other'),
                           dict(interface='other'), dict(token='0' * 32), dict(pending_setup=True)):
                path.write_text(json.dumps({**owner, **change}))
                with self.assertRaisesRegex(RuntimeError, 'does not match'):
                    release['shaping_owner']('lo')
            path.write_text(json.dumps(owner))
            with self.assertRaisesRegex(RuntimeError, 'no controller'):
                release['shaping_owner']('lo', os.getppid())
            release['verify_idle_controller']()
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(RuntimeError, 'still holds'):
                release['verify_idle_controller']()
            with patch.object(Path, 'stat', root_controller):
                with self.assertRaisesRegex(RuntimeError, 'no controller'):
                    release['shaping_owner']('lo', os.getpid())
                self.assertEqual(release['shaping_owner']('lo', os.getppid()), token)

    def test_cleanup_refuses_live_writer_changed_token_helper_and_residue(self):
        self.active_shaping()
        policy = dict(self.shape, owner_token=self.owner)
        cleanup = release['release_shaping']
        with self.assertRaisesRegex(RuntimeError, 'Unexpected shaping ownership'):
            cleanup(self.host, self.old_manifest, policy)
        self.running = False
        with self.assertRaisesRegex(RuntimeError, 'Unexpected shaping ownership'):
            cleanup(self.host, self.old_manifest, dict(policy, owner_token='e' * 32))
        with patch.dict(scope, digest=lambda path: 'f' * 64):
            with self.assertRaisesRegex(RuntimeError, 'helper changed'):
                cleanup(self.host, self.old_manifest, policy)
        self.host.run.assert_not_called()
        self.host.run.side_effect = lambda *args: '{"stopped":true}'
        with self.assertRaisesRegex(RuntimeError, 'could not verify cleanup'):
            cleanup(self.host, self.old_manifest, policy)
        self.host.run.side_effect = subprocess.CalledProcessError(1, 'controller')
        with self.assertRaisesRegex(RuntimeError, 'not confirmed'):
            cleanup(self.host, self.old_manifest, policy)

    def recovery_fixture(self):
        self.active_shaping()
        self.write_preferences(self.data / 'rules.db')
        self.old_manifest.update(rescue={'flowgate': 'a' * 64})
        self.api['flowgate_tables'] = Mock(return_value=[])
        self.reconciled = []
        self.journal = dict(interface='test0', token=self.owner)
        patcher = patch.dict(scope, cleanup=release['cleanup'], read_shaping_journal=lambda: self.journal,
                             existing=lambda p: p.exists() or p.name == 'flowgate.service',
                             verify_shaping_daemon=Mock(), verify_idle_controller=Mock())
        patcher.start()
        self.addCleanup(patcher.stop)

        def command(*args):
            self.run_host(*args)
            if args == ('systemctl', 'stop', 'flowgate.service'):
                self.running = False
                self.change()
            elif '--cleanup-only' in args:
                self.assertFalse(self.running)
                self.assertEqual(args[3], str(self.old / 'controller.py'))
                self.assertEqual(args[args.index('--interface') + 1], 'test0')
                self.reconciled.append(self.owner)
                self.owner = None
                return '{"stopped":true}'
            elif args == ('systemctl', 'start', 'flowgate.service'):
                self.assertFalse(self.owner)
                self.owner = 'c' * 32
                self.state['protection'].update(desired_mode='monitoring')

        self.host.run.side_effect = command

    def test_update_requires_unchanged_unambiguous_intent_before_stop(self):
        path = self.data / 'protection.json'
        for data in (None, b'', b'{"schema":true,"mode":"both"}', b'{"schema":1,"mode":"incoming"}',
                     b'{"schema":1,"mode":"both","mode":"both"}', b'{"schema":1,"mode":"both","x":1}'):
            with self.subTest(data=data):
                if data is None:
                    path.unlink()
                else:
                    path.write_bytes(data)
                self.assert_refused('protection intent')
                self.assertEqual(path.read_bytes() if path.exists() else None, data)
        self.assertFalse(list(self.data.glob('protection.saved-*')))

    def test_damaged_intent_after_stop_is_not_overwritten_on_refusal(self):
        path = self.data / 'protection.json'
        self.change_before_quiesce = lambda: path.write_bytes(b'broken')
        with self.assertRaisesRegex(RuntimeError, 'protection intent'):
            self.install()
        self.assertEqual(path.read_bytes(), b'broken')
        self.assertNotIn('protection-start', self.operations)
        self.assertNotIn('systemctl-stop', self.operations)
        self.assertTrue(self.pending.exists())

    def test_recovery_preserves_damaged_regular_intent_and_retries(self):
        self.recovery_fixture()
        path = self.data / 'protection.json'
        damaged = b'{"schema":1,"mode":"monitoring","mode":"both"}' + b' ' * 8192
        path.write_bytes(damaged)
        release['cleanup'](self.api, self.host, self.old_manifest)
        self.assertEqual(path.read_bytes(), release['MONITORING'])
        saved, = self.data.glob('protection.saved-*')
        self.assertEqual(saved.read_bytes(), damaged)
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        scope['fsync_dir'].assert_called_with(self.data)
        release['cleanup'](self.api, self.host, self.old_manifest)
        self.assertEqual(list(self.data.glob('protection.saved-*')), [saved])

    def test_recovery_refuses_unsafe_or_unpreservable_intent_before_stop(self):
        self.recovery_fixture()
        path = self.data / 'protection.json'
        path.write_bytes(b'damaged')
        with patch.dict(scope, fsync_dir=Mock(side_effect=OSError('storage unavailable'))):
            with self.assertRaisesRegex(OSError, 'storage unavailable'):
                release['cleanup'](self.api, self.host, self.old_manifest)
        self.assertEqual(path.read_bytes(), b'damaged')
        path.unlink()
        target = self.data / 'target'
        target.write_bytes(b'sentinel')
        path.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, 'Non-regular'):
            release['cleanup'](self.api, self.host, self.old_manifest)
        self.assertTrue(path.is_symlink())
        self.assertEqual(target.read_bytes(), b'sentinel')
        path.unlink()
        os.mkfifo(path)
        with self.assertRaisesRegex(RuntimeError, 'Non-regular'):
            release['cleanup'](self.api, self.host, self.old_manifest)
        self.assertTrue(path.is_fifo())
        self.assertNotIn(('systemctl', 'stop', 'flowgate.service'), self.operations)

    def test_legacy_recovery_preserves_damaged_intent_before_stop(self):
        path = self.data / 'protection.json'
        data = b'{"schema":1,"mode":"both","mode":"monitoring"}'
        path.write_bytes(data)
        mapping = {'/usr/local/lib/flowgate/current': self.old, '/var/lib/flowgate/protection.json': path}
        def verify(*args, **kwargs):
            saved, = self.data.glob('protection.saved-*')
            self.assertEqual(saved.read_bytes(), data)
            self.assertEqual(json.loads(path.read_bytes()), {'schema': 1, 'mode': 'monitoring'})
        code = compile((ROOT / 'deployment/recover.py').read_text(), 'legacy-recovery', 'exec')
        with patch('pathlib.Path', side_effect=mapping.__getitem__), patch('os.geteuid', return_value=0), \
                patch('subprocess.run', side_effect=verify) as run:
            exec(code, {})
        self.assertEqual(run.call_count, 4)

    def test_recover_verified_live_shaping_restarts_in_monitoring(self):
        self.recovery_fixture()
        before = deepcopy(self.shape)
        release['recover'](SimpleNamespace(rollback=False, stop_only=False), self.api, self.host,
                           self.old_manifest, None)
        self.assertEqual(self.reconciled, ['b' * 32])
        self.assertTrue(self.running)
        self.assertEqual(self.owner, 'c' * 32)
        self.assertEqual(self.shape, before)
        self.assertEqual((self.data / 'protection.json').read_bytes(), release['MONITORING'])
        self.assertEqual(self.api['flowgate_tables'].call_count, 1)
        self.assertIn('upload-status', self.operations)

    def test_recovery_rechecks_controller_generation_and_durable_policy(self):
        self.recovery_fixture()
        verify = release['verify_recovered_shaping']
        with self.assertRaisesRegex(RuntimeError, 'fresh shaping controller'):
            verify(self.host, self.state, {'owner_token': self.owner})
        self.shape['configured_caps'][0]['traffic_priority'] = 'low'
        with self.assertRaisesRegex(RuntimeError, 'Saved shaping policy differs'):
            verify(self.host, self.state, {'owner_token': 'e' * 32})

    def test_recovery_checks_running_executable_and_digest(self):
        verify = release['verify_shaping_daemon']
        binary = self.old / 'flowgate'
        binary.write_bytes(b'wrong image')
        with self.assertRaisesRegex(RuntimeError, 'daemon differs'):
            verify(os.getpid(), self.old, self.old_manifest)
        # secure_file is stubbed so this fixture can exercise /proc identity
        # with the current interpreter, without installing a privileged binary.
        with patch.dict(scope, secure_file=lambda path: Path('/proc/self/exe')):
            verify(os.getpid(), self.old, self.old_manifest)
            with patch.dict(scope, digest=lambda path: 'f' * 64):
                with self.assertRaisesRegex(RuntimeError, 'daemon differs'):
                    verify(os.getpid(), self.old, self.old_manifest)

    def test_pre_snapshot_recovery_with_live_controller_leaves_it_running(self):
        self.recovery_fixture()
        release['recover_unchanged'](self.api, self.host, (self.old, self.old_manifest))
        self.assertEqual(self.owner, 'b' * 32)
        self.assertEqual(self.state['protection']['desired_mode'], 'both')
        self.host.run.assert_not_called()
        scope['verify_shaping_daemon'].assert_called_once()

    def test_pre_snapshot_recovery_reconciles_stopped_predecessor_before_restart(self):
        self.recovery_fixture()
        self.running = False
        self.state['protection'].update(desired_mode='monitoring')

        def restart(*args):
            self.assertFalse(self.owner)
            self.owner = 'c' * 32
            return self.restart_unchanged(*args)

        self.api['restart_unchanged'] = restart
        release['recover_unchanged'](self.api, self.host, (self.old, self.old_manifest))
        self.assertEqual(self.reconciled, ['b' * 32])
        self.assertEqual(self.owner, 'c' * 32)
        self.assertTrue(self.running)
        self.assertIn('upload-status', self.operations)

    def test_stop_only_reconciles_verified_stopped_generation_without_api(self):
        self.recovery_fixture()
        self.running = False
        self.host.api.side_effect = AssertionError('daemon unavailable')
        release['recover'](SimpleNamespace(rollback=False, stop_only=True), self.api, self.host,
                           self.old_manifest, None)
        self.assertEqual(self.reconciled, ['b' * 32])
        self.assertFalse(self.running)
        self.assertFalse(self.owner)
        scope['verify_idle_controller'].assert_called_once()

    def test_normal_controller_shutdown_skips_second_cleanup(self):
        self.recovery_fixture()
        self.change = lambda: setattr(self, 'owner', None)
        release['cleanup'](self.api, self.host, self.old_manifest)
        self.assertFalse(self.owner)
        self.assertFalse(self.reconciled)

    def test_recovery_refuses_untrusted_controller_before_service_change(self):
        self.recovery_fixture()
        for field in ('verify_shaping_daemon', 'shaping_owner', 'verify_idle_controller'):
            self.running = field != 'verify_idle_controller'
            with self.subTest(field=field), patch.dict(scope, {field: Mock(side_effect=RuntimeError('conflict'))}):
                with self.assertRaisesRegex(RuntimeError, 'conflict'):
                    release['cleanup'](self.api, self.host, self.old_manifest)
        with patch.dict(scope, digest=lambda p: 'e' * 64 if p.name == 'controller.py' else 'a' * 64):
            with self.assertRaisesRegex(RuntimeError, 'helper changed'):
                release['cleanup'](self.api, self.host, self.old_manifest)
        self.host.run.assert_not_called()
        self.assertEqual(release['protection_intent'](self.data / 'protection.json'), 'both')

    def test_recovery_never_adopts_new_owner_during_shutdown(self):
        self.recovery_fixture()
        for initial in (None, 'b' * 32):
            self.owner = initial
            self.running = True
            self.change = lambda: setattr(self, 'owner', 'd' * 32)
            with self.assertRaisesRegex(RuntimeError, 'Unexpected shaping ownership'):
                release['cleanup'](self.api, self.host, self.old_manifest)
            self.assertEqual(self.owner, 'd' * 32)
            self.assertFalse(self.reconciled)

    def test_restart_requires_new_verified_owner_and_exact_policy(self):
        self.active_shaping()
        settings = release['saved_settings'](self.host, self.before)
        verify = release['verify_saved_settings']
        with self.assertRaisesRegex(RuntimeError, 'fresh shaping controller'):
            verify(self.host, settings, self.state)
        self.owner = 'e' * 32
        self.shape.update(version=1, applied_version=1)
        self.shape['configured_caps'][0]['traffic_priority'] = 'low'
        with self.assertRaisesRegex(RuntimeError, 'Saved shaping differs'):
            verify(self.host, settings, self.state)

    def test_inactive_saved_only_policy_needs_no_controller(self):
        self.active_shaping()
        self.owner = None
        self.shape.update(enabled=False, status='Disabled', kernel=None)
        self.shape['configured_caps'][0].update(stored_only=True)
        settings = release['saved_settings'](self.host, self.before)
        self.shape.update(version=1, applied_version=1)
        release['verify_saved_settings'](self.host, settings, self.state)
        self.host.run.assert_not_called()

    def test_recheck_edit_while_monitoring_refuses_before_service_stop(self):
        self.save_intent('monitoring')
        self.before['protection'] = {'id': 'already-stopped', 'state': 'stopped', 'desired_mode': 'monitoring'}
        self.state = deepcopy(self.before)
        self.change = lambda: self.checks.update(enabled=False, revision='2')
        self.assert_refused('connection_checks changed')

    def test_collector_stop_after_protection_stop_refuses_before_quiesce(self):
        self.change_before_quiesce = self.stopped_collector
        self.assert_refused('collector changed', protection_stopped=True)
        self.assertIn('protection-start', self.operations)
        self.assertEqual(self.state['protection']['desired_mode'], 'both')
        self.assertEqual(self.state['traffic_monitor']['state'], 'stopped')

    def test_deliberate_concurrent_stop_is_not_undone(self):
        def deliberate_stop():
            self.request('protection-stop', protection_id=self.state['protection']['id'])
        self.change_before_quiesce = deliberate_stop
        with patch('builtins.print') as output:
            self.assert_refused('Protection intent changed', protection_stopped=True)
        text = '\n'.join(str(call.args[0]) for call in output.call_args_list if call.args)
        self.assertIn('Protection mode before the upgrade was both.', text)
        self.assertIn('FlowGate protection is now off. Monitoring continues.', text)
        self.assertIn('Check readiness, then Start protection.', text)
        self.assertEqual(self.operations.count('protection-stop'), 2)
        self.assertNotIn('protection-start', self.operations)
        self.assertEqual(self.state['protection']['desired_mode'], 'monitoring')

    def test_deliberate_stop_racing_restoration_wins(self):
        self.change_before_quiesce = self.stopped_collector

        def request(operation='list', **fields):
            if operation == 'protection-start':
                self.request('protection-stop', protection_id=fields['protection_id'])
            return self.request(operation, **fields)

        self.host.api.side_effect = request
        self.assert_refused('collector changed', protection_stopped=True)
        self.assertEqual(self.operations.count('protection-start'), 1)
        self.assertEqual(self.operations.count('protection-stop'), 3)
        self.assertEqual(self.state['protection']['desired_mode'], 'monitoring')

    def test_unacknowledged_stop_cannot_authorize_restoration(self):
        def request(operation='list', **fields):
            result = self.request(operation, **fields)
            if operation == 'protection-stop':
                raise OSError('lost Stop response')
            return result

        self.host.api.side_effect = request
        with self.assertRaisesRegex(RuntimeError, 'Installer Stop was not acknowledged'):
            self.install()
        self.assertNotIn('protection-start', self.operations)
        self.assertTrue(self.pending.exists())
        self.host.api.side_effect = self.request
        self.assert_recovery_repeatable('leave-running')

    def test_shutdown_refusal_restores_protection_if_predecessor_remains_running(self):
        def refused(host, path, stamp, *, before_quiesce, **kwargs):
            before_quiesce()
            raise RuntimeError('service stop refused')

        self.host_installer.side_effect = refused
        self.assert_refused('service stop refused', protection_stopped=True)
        self.assertTrue(self.running)
        self.assertIn('protection-start', self.operations)
        self.assertEqual(self.state['protection']['desired_mode'], 'both')

    def test_pending_is_kept_if_protection_restoration_cannot_be_verified(self):
        self.change_before_quiesce = self.stopped_collector

        def request(operation='list', **fields):
            if operation == 'protection-start':
                raise RuntimeError('restore unavailable')
            return self.request(operation, **fields)

        self.host.api.side_effect = request
        with self.assertRaisesRegex(RuntimeError, 'Protection outcome could not be verified'):
            self.install()
        self.assertEqual(json.loads(self.pending.read_text())['previous_mode'], 'both')
        self.assertNotIn('systemctl-stop', self.operations)

    def recover(self, *, restore_snapshot=False):
        pending = self.pending if self.pending.exists() else None
        receipt = pending or self.data / 'standalone.json'
        release['recover'](SimpleNamespace(rollback=False, stop_only=False, restore_snapshot=restore_snapshot),
                           self.api, self.host, json.loads(receipt.read_text()), pending)

    def interrupt(self, point):
        def install_backend(host, path, stamp, *, before_quiesce, snapshot_ready, **kwargs):
            if point == 'running':
                raise KeyboardInterrupt
            before_quiesce()
            self.running = False
            if point != 'before-snapshot':
                record = json.loads(self.pending.read_text())
                backup = release['recovery_backup'](record)
                self.write_snapshot(backup, stamp)
                if point != 'manifest-just-written':
                    snapshot_ready()
                if point == 'missing-snapshot':
                    (backup / 'rollback-files.json').unlink()
                if point == 'invalid-snapshot':
                    (backup / 'rollback-0').write_bytes(b'bad snapshot')
                if point in ('missing-snapshot', 'invalid-snapshot'):
                    self.running = True
            raise KeyboardInterrupt

        self.host_installer.side_effect = install_backend
        with self.assertRaises(KeyboardInterrupt):
            self.install()
        self.assertTrue(self.pending.exists())

    def write_snapshot(self, backup, stamp):
        backup.mkdir(parents=True)
        files = [self.data / 'rules.db', self.data / 'decisions.db', self.etc / 'zones.json',
                 self.etc / 'administrator.json', Path(self.api['DROPIN']), *map(Path, self.api['TOOLS'].values())]
        snapshot = {str(path): None for path in files}
        for i, name in enumerate(release['UNITS']):
            filename = f'rollback-{i}'
            (backup / filename).write_bytes(name.encode())
            snapshot['/etc/systemd/system/' + name] = {'file': filename, 'mode': 0o644, 'sha256': 'a' * 64}
        (backup / 'rollback-files.json').write_text(json.dumps(snapshot))
        (backup / 'install-record.json').write_text(json.dumps({
            'release': NEW, 'stamp': stamp, 'previous_current': str(self.old),
            'unit_enabled': {name: True for name in release['UNITS']},
        }))

    def assert_recovery_repeatable(self, first_action):
        self.recover(restore_snapshot=first_action == 'rollback')
        self.assertFalse(self.pending.exists())
        self.assertTrue(self.running)
        self.assertEqual((self.base / 'current').resolve(), self.old)
        self.assertEqual('restart-unchanged' in self.operations, first_action == 'restart-unchanged')
        self.assertEqual('rollback' in self.operations, first_action == 'rollback')
        self.assertEqual(self.cleaned.call_count, int(first_action == 'rollback'))
        self.recover()
        self.assertTrue(self.running)
        self.assertFalse(self.pending.exists())
        self.before = deepcopy(self.state)
        self.host_installer.side_effect = self.install_backend
        self.install()
        self.assertFalse(self.pending.exists())

    def test_interrupted_with_predecessor_still_running_and_no_snapshot(self):
        self.interrupt('running')
        self.assert_recovery_repeatable('leave-running')

    def test_interrupted_immediately_before_snapshot_creation(self):
        self.interrupt('before-snapshot')
        self.assert_recovery_repeatable('restart-unchanged')

    def test_interrupted_as_snapshot_manifest_appears(self):
        self.interrupt('manifest-just-written')
        self.assert_recovery_repeatable('restart-unchanged')

    def test_interrupted_immediately_after_snapshot_creation(self):
        self.interrupt('after-snapshot')
        with self.assertRaisesRegex(RuntimeError, '--restore-snapshot'):
            self.recover()
        self.cleaned.assert_not_called()
        self.assert_recovery_repeatable('rollback')

    def test_interrupted_update_does_not_replace_later_rules_without_authorization(self):
        self.interrupt('after-snapshot')
        rules = self.data / 'rules.db'
        rules.write_bytes(b'current rules with later edits')
        with self.assertRaisesRegex(RuntimeError, '--restore-snapshot'):
            self.recover()
        self.assertEqual(rules.read_bytes(), b'current rules with later edits')
        self.assertTrue(self.pending.exists())
        self.cleaned.assert_not_called()
        self.assertNotIn('rollback', self.operations)
        self.recover(restore_snapshot=True)
        self.assertIn('rollback', self.operations)
        self.assertFalse(self.pending.exists())

    def test_external_recovery_saves_edits_with_legacy_bundled_installer(self):
        self.interrupt('after-snapshot')
        backup = release['recovery_backup'](json.loads(self.pending.read_bytes()))
        self.etc.mkdir(exist_ok=True)
        zones = self.etc / 'zones.json'
        zones.write_bytes(b'changed zones')
        self.recover(restore_snapshot=True)
        saved, = backup.glob('before-restore-*')
        self.assertEqual((saved / zones.relative_to('/')).read_bytes(), b'changed zones')

    def test_emergency_stop_uses_cleanup_checks_even_if_first_cutover_incomplete(self):
        record = dict(self.interrupt_first_install(), phase='snapshot-ready')
        self.pending.write_text(json.dumps(record))
        (self.base / 'current').symlink_to(self.target)
        self.receipt.write_text('{}')
        with patch.dict(scope, verify_first_cutover=Mock(side_effect=RuntimeError('bad backup or desktop'))):
            release['recover'](SimpleNamespace(stop_only=True, rollback=False),
                               self.api, self.host, record, self.pending)
        self.cleaned.assert_called_once_with(self.api, self.host, record)
        self.assertEqual(json.loads(self.pending.read_bytes()), record)

    def test_first_cutover_requires_matching_receipt_and_distinct_recovery_path(self):
        record = self.interrupt_first_install()
        self.target.mkdir()
        manifest = {'release': NEW, 'files': {}}
        (self.target / 'manifest.json').write_text(json.dumps(manifest))
        self.api['previous_release_for_path'].return_value = manifest
        self.api['flowgate_tables'] = Mock(return_value=[])
        partial = dict(record, phase='snapshotting')
        self.pending.write_text(json.dumps(partial))
        with self.assertRaisesRegex(RuntimeError, 'requires recover'):
            self.install()
        with self.assertRaisesRegex(RuntimeError, 'without --purge'):
            self.recover()
        self.cleaned.assert_not_called()
        release['verify_first_cutover'](self.api, self.host, partial, removing=True)
        with self.assertRaisesRegex(RuntimeError, 'snapshot directory is missing'):
            release['verify_first_cutover'](self.api, self.host, dict(partial, phase='snapshot-ready'), removing=True)
        self.receipt.write_text(json.dumps(dict(record, uid=1234)))
        with self.assertRaisesRegex(RuntimeError, 'receipts differ'):
            release['verify_first_cutover'](self.api, self.host, partial, removing=True)
        self.assertTrue(self.pending.exists())
        self.assertEqual((self.data / 'rules.db').read_bytes(), b'retained')

    def test_missing_required_snapshot_does_not_stop_running_predecessor(self):
        self.interrupt('missing-snapshot')
        with self.assertRaisesRegex(RuntimeError, 'Required rollback snapshot is missing'):
            self.recover()
        self.cleaned.assert_not_called()
        self.assertTrue(self.running)
        self.assertTrue(self.pending.exists())

    def test_invalid_snapshot_does_not_stop_running_predecessor(self):
        self.interrupt('invalid-snapshot')
        digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
        with patch.dict(scope, digest=digest):
            with self.assertRaisesRegex(RuntimeError, 'Rollback backup integrity check failed'):
                self.recover()
        self.cleaned.assert_not_called()
        self.assertTrue(self.running)
        self.assertTrue(self.pending.exists())

    def test_unchanged_state_permits_handoff(self):
        self.assertIsNone(self.install('update'))
        self.assertIn('protection-stop', self.operations)
        self.assertIn('systemctl-stop', self.operations)


if __name__ == '__main__':
    unittest.main()
