import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pilot_common as common
import pilot_permanent as tool
import pilot_permanent_remote as remote

ENDS_AT = '2026-12-31T08:37:31+00:00'


def b64(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


NEW_PLAN = {'format': common.PERMANENT_FORMAT, 'permanent': True, 'accountId': common.ACCOUNT}
NEW_KEY = {'keyId': 'new-synthetic', 'applicationKey': 'synthetic', 'expiresAt': None, 'permanent': True}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class RemoteSwitchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='sikkerheit-switch-')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        sources = {rel: base64.b64encode(b'# new ' + rel.encode() + b'\n').decode() for rel in tool.SOURCES}
        self.payload = {'previousEndsAt': ENDS_AT, 'plan': b64(NEW_PLAN), 'writer': b64(NEW_KEY), 'monitor': b64(NEW_KEY),
                        'sources': sources}
        self.paths, self.system = tool.sandbox(self.base, self.payload)
        self.payload['expectedHashes'] = remote.current_hashes(self.paths, sorted(sources))
        self.before = {path: Path(path).read_bytes() for path in self.payload['expectedHashes']}

    def assert_unchanged(self):
        for path, data in self.before.items():
            self.assertEqual(Path(path).read_bytes(), data, path)
        self.assertFalse(self.paths.artifact.exists())

    def test_the_switch_replaces_what_it_should_and_removes_the_end_timers(self):
        result = remote.apply(self.payload, self.paths, self.system)
        self.assertEqual(result['endTimersRemoved'], ['sikkerheit-company-pilot-end.timer', 'sikkerheit-company-m365-observation-end.timer'])
        self.assertFalse(result['appRestarted'])
        for rel in tool.SOURCES:
            self.assertEqual((self.paths.source / rel).read_bytes(), b'# new ' + rel.encode() + b'\n')
        self.assertTrue(json.loads((self.paths.credentials / 'pilot-plan.json').read_text())['permanent'])
        self.assertEqual(json.loads((self.paths.credentials / 'b2-writer.json').read_text())['keyId'], 'new-synthetic')
        for path in remote.unit_files(self.paths):
            self.assertFalse(path.exists(), path)
            self.assertFalse(path.parent.name.endswith('.d') and path.parent.exists())
        self.assertIn(['guard'], self.system.calls)
        self.assertIn(['writer-probe'], self.system.calls)
        self.assertLess(self.system.calls.index(['systemctl', 'disable', '--now', 'sikkerheit-company-pilot-end.timer']),
                        self.system.calls.index(['guard']))
        self.assertTrue((self.paths.artifact / 'result.json').exists())

    def test_replaced_files_are_kept_byte_for_byte(self):
        remote.apply(self.payload, self.paths, self.system)
        manifest = json.loads((self.paths.artifact / 'before/manifest.json').read_text())
        self.assertEqual(set(manifest), set(self.before))
        for path, entry in manifest.items():
            self.assertEqual((self.paths.artifact / 'before' / entry['copy']).read_bytes(), self.before[path])
            self.assertEqual(entry['sha256'], hashlib.sha256(self.before[path]).hexdigest())

    def test_refuses_to_run_twice(self):
        remote.apply(self.payload, self.paths, self.system)
        with self.assertRaisesRegex(ValueError, 'already_applied_or_partial'):
            remote.apply(self.payload, self.paths, self.system)

    def test_changed_server_file_stops_before_any_change(self):
        target = self.paths.source / 'tools/vps/backup.py'
        target.write_text('# edited on the server\n')
        self.before[str(target)] = target.read_bytes()
        with self.assertRaisesRegex(ValueError, 'server_file_changed_backup.py'):
            remote.apply(self.payload, self.paths, self.system)
        self.assert_unchanged()

    def test_missing_end_timer_stops_before_any_change(self):
        (self.paths.systemd / 'sikkerheit-company-pilot-end.timer').unlink()
        del self.before[str(self.paths.systemd / 'sikkerheit-company-pilot-end.timer')]
        with self.assertRaisesRegex(ValueError, 'server_file_changed'):
            remote.apply(self.payload, self.paths, self.system)
        self.assert_unchanged()

    def test_inactive_timer_stops_before_any_change(self):
        with patch.object(self.system, 'is_active', return_value='inactive'), self.assertRaisesRegex(ValueError, 'timer_inactive_'):
            remote.apply(self.payload, self.paths, self.system)
        self.assert_unchanged()

    def test_plan_guards(self):
        (self.paths.credentials / 'pilot-plan.json').write_text(json.dumps({'endsAt': '2026-01-01T00:00:00+00:00'}))
        with self.assertRaisesRegex(ValueError, 'plan_not_the_approved_window'):
            remote.apply(self.payload, self.paths, self.system)
        (self.paths.credentials / 'pilot-plan.json').write_text(json.dumps({'permanent': True}))
        with self.assertRaisesRegex(ValueError, 'plan_already_permanent'):
            remote.apply(self.payload, self.paths, self.system)

    def test_payload_must_be_the_permanent_material(self):
        for field, value, code in (('plan', {'endsAt': 'x', 'permanent': True}, 'payload_plan_not_permanent'),
                                   ('writer', {'keyId': 'a', 'expiresAt': '2030'}, 'payload_writer_key_not_permanent'),
                                   ('monitor', {'keyId': 'a', 'permanent': False}, 'payload_monitor_key_not_permanent')):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, code):
                remote.apply({**self.payload, field: b64(value)}, self.paths, self.system)
        with self.assertRaisesRegex(ValueError, 'recovery_key_must_stay_on_the_mac'):
            remote.apply({**self.payload, 'recovery': b64(NEW_KEY)}, self.paths, self.system)
        self.assert_unchanged()

    def test_a_held_maintenance_lock_is_waited_for_then_refused(self):
        original = remote.maintenance_lock
        lock_path = self.paths.root / '.maintenance.lock'
        with lock_path.open('a') as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(remote, 'maintenance_lock', lambda path: original(path, timeout=0.05, interval=0.01)), \
                 self.assertRaisesRegex(ValueError, 'maintenance_lock_busy'):
                remote.apply(self.payload, self.paths, self.system)
        self.assert_unchanged()

    def assert_restored(self):
        for path, data in self.before.items():
            self.assertEqual(Path(path).read_bytes(), data, path)
        self.assertIn(['systemctl', 'enable', '--now', 'sikkerheit-company-pilot-end.timer'], self.system.calls)
        self.assertTrue((self.paths.artifact / 'rolled-back.json').exists())

    def test_a_closed_guard_after_the_switch_restores_everything(self):
        with patch.object(self.system, 'guard', return_value={'backupAllowed': False}), \
             self.assertRaisesRegex(ValueError, 'guard_closed_after_switch'):
            remote.apply(self.payload, self.paths, self.system)
        self.assert_restored()

    def test_a_failing_writer_probe_restores_everything(self):
        with patch.object(self.system, 'writer_probe', side_effect=subprocess.CalledProcessError(1, 'restic')), \
             self.assertRaises(subprocess.CalledProcessError):
            remote.apply(self.payload, self.paths, self.system)
        self.assert_restored()

    def test_a_failure_during_unit_removal_restores_everything(self):
        with patch.object(self.system, 'load_state', return_value='loaded'), \
             self.assertRaisesRegex(ValueError, 'end_timer_still_loaded_'):
            remote.apply(self.payload, self.paths, self.system)
        self.assert_restored()

    def test_after_a_rollback_the_run_stays_refused_for_review(self):
        with patch.object(self.system, 'guard', return_value={'backupAllowed': False}), self.assertRaises(ValueError):
            remote.apply(self.payload, self.paths, self.system)
        with self.assertRaisesRegex(ValueError, 'already_applied_or_partial'):
            remote.apply(self.payload, self.paths, self.system)
        with self.assertRaisesRegex(ValueError, 'nothing_to_roll_back'):
            remote.rollback({'rollbackDeadlineEpoch': float('inf')}, self.paths, self.system)

    def test_operator_rollback_restores_files_and_timers(self):
        remote.apply(self.payload, self.paths, self.system)
        result = remote.rollback({'rollbackDeadlineEpoch': float('inf')}, self.paths, self.system)
        self.assertTrue(result['rolledBack'])
        self.assert_restored()
        with self.assertRaisesRegex(ValueError, 'nothing_to_roll_back'):
            remote.rollback({'rollbackDeadlineEpoch': float('inf')}, self.paths, self.system)

    def test_rollback_is_refused_once_the_old_dates_are_near(self):
        remote.apply(self.payload, self.paths, self.system)
        with self.assertRaisesRegex(ValueError, 'rollback_refused_end_dates_near_or_passed'):
            remote.rollback({'rollbackDeadlineEpoch': 100.0}, self.paths, self.system, clock=lambda: 200.0)
        self.assertFalse((self.paths.artifact / 'rolled-back.json').exists())

    def test_hash_mode_is_read_only(self):
        hashes = remote.current_hashes(self.paths, list(tool.SOURCES))
        self.assertTrue(all(value == sha(path) for path, value in hashes.items()))

    def test_remote_program_runs_as_a_standalone_script(self):
        source = (Path(tool.__file__).resolve().parent / 'pilot_permanent_remote.py').read_text()
        result = subprocess.run([sys.executable, '-I', '-c', source, 'hashes'], input=json.dumps({'sources': ['tools/vps/backup.py']}).encode(),
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        hashes = json.loads(result.stdout)
        self.assertIn('/opt/sikkerheit/tools/vps/backup.py', hashes)
        result = subprocess.run([sys.executable, '-I', '-c', source, 'bogus'], input=b'{}', capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr)['safeCode'], 'unknown_mode')


class ToolTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='sikkerheit-tool-')
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve() / 'work'
        original = {'format': 'sikkerheit-company-storage-v1', 'startsAt': '2026-10-22T08:37:31+00:00', 'endsAt': '2026-11-05T08:37:31+00:00',
                    'recoveryUntil': '2026-12-31T08:37:31+00:00', 'accountId': common.ACCOUNT, 'journalBucket': common.AWS_BUCKET,
                    'region': 'eu-north-1', 'backupBucket': common.B2_BUCKET, 'backupPrefix': common.PREFIX, 'maxAccountBytes': 8_000_000_000,
                    'uploadReserveBytes': 256_000_000, 'maxPayloadBytes': 64_000_000, 'maxActiveRepositoryBytes': 128_000_000}
        common.private_write(self.work / 'pilot-plan.json', original)
        common.private_write(self.work / 'extension/pilot-plan.json',
                             {**original, 'endsAt': ENDS_AT, 'recoveryUntil': '2027-01-31T08:37:31+00:00', 'extension': {'approvedBy': 'owner'}})
        patcher = patch.multiple(common, WORK=self.work, EXTENSION=self.work / 'extension/pilot-plan.json',
                                 PERMANENT=self.work / 'permanent/pilot-plan.json')
        patcher.start()
        self.addCleanup(patcher.stop)

    def keys(self):
        for kind in ('writer', 'monitor', 'recovery'):
            common.private_write(self.work / 'b2-permanent' / (kind + '.json'), {**NEW_KEY, 'bucket': common.B2_BUCKET})
            common.private_write(self.work / 'b2-permanent' / (kind + '.verified.json'), {'scopeVerified': True})

    def ready(self):
        tool.prepare()
        self.keys()
        common.private_write(self.work / 'permanent/aws-result.json', {'writer': {}})

    def test_prepare_writes_a_dateless_owner_approved_plan_once(self):
        result = tool.prepare()
        self.assertTrue(result['permanent'])
        self.assertIsNone(result['endsAt'])
        self.assertEqual(result['maxActiveRepositoryBytes'], common.PERMANENT_MAX_REPOSITORY_BYTES)
        value = common.private_json(common.PERMANENT)
        self.assertNotIn('endsAt', value)
        self.assertEqual(value['approval']['approvedBy'], 'owner')
        self.assertEqual(value['approval']['previousEndsAt'], ENDS_AT)
        with self.assertRaisesRegex(ValueError, 'permanent_plan_exists'):
            tool.prepare()

    def test_payload_needs_every_owner_step(self):
        with self.assertRaisesRegex(ValueError, 'prepare_first'):
            tool.build_payload()
        tool.prepare()
        with self.assertRaisesRegex(ValueError, 'new_b2_keys_missing_writer'):
            tool.build_payload()
        self.keys()
        with self.assertRaisesRegex(ValueError, 'aws_policies_not_updated'):
            tool.build_payload()
        common.private_write(self.work / 'permanent/aws-result.json', {'writer': {}})
        payload = tool.build_payload()
        self.assertEqual(sorted(payload['sources']), sorted(tool.SOURCES))
        self.assertNotIn('recovery', payload)
        self.assertEqual(payload['previousEndsAt'], ENDS_AT)
        self.assertEqual(json.loads(base64.b64decode(payload['plan']))['permanent'], True)

    def test_dry_run_is_local_and_rehearses_apply_and_rollback(self):
        self.ready()
        with patch.object(tool.subprocess, 'run', side_effect=AssertionError('dry run must not start a process')):
            result = tool.vps_dry_run()
        self.assertTrue(result['dryRun'])
        self.assertTrue(result['localOnly'])
        self.assertTrue(result['secondApplyRefused'])
        self.assertTrue(result['rollbackRehearsed'])
        self.assertFalse(result['recoveryKeySent'])
        self.assertIn('systemctl disable --now sikkerheit-company-m365-observation-end.timer', result['sandboxActions'])
        self.assertFalse((self.work / 'permanent/vps-result.json').exists())

    def test_dry_run_keeps_the_real_payload_checks(self):
        tool.prepare()
        self.keys()
        common.private_write(self.work / 'permanent/aws-result.json', {'writer': {}})
        common.private_write(self.work / 'b2-permanent/monitor.json.bad', {})
        (self.work / 'b2-permanent/monitor.json').unlink()
        common.private_write(self.work / 'b2-permanent/monitor.json', {'keyId': 'old', 'expiresAt': '2026-12-31T00:00:00+00:00'})
        with self.assertRaisesRegex(ValueError, 'payload_monitor_key_not_permanent'):
            tool.vps_dry_run()

    def record_response(self, overrides=None):
        response = {}
        for rel, value in tool.DEPLOYED_SOURCE_SHA256.items():
            response['/opt/sikkerheit/' + rel] = value
        response['/srv/sikkerheit-test/backup-credentials/pilot-plan.json'] = hashlib.sha256(common.EXTENSION.read_bytes()).hexdigest()
        for name, source in (('b2-writer.json', 'writer.json'), ('b2-monitor.json', 'monitor.json')):
            response['/srv/sikkerheit-test/backup-credentials/' + name] = hashlib.sha256((self.work / 'b2-extension' / source).read_bytes()).hexdigest()
        for unit in remote.unit_files(remote.Paths()):
            response[str(unit)] = 'a' * 64
        response.update(overrides or {})
        return response

    def old_keys(self):
        for name in ('writer.json', 'monitor.json'):
            common.private_write(self.work / 'b2-extension' / name, {'keyId': 'old'})

    def test_record_refuses_a_server_that_differs_and_keeps_evidence(self):
        self.ready()
        self.old_keys()
        response = self.record_response({'/opt/sikkerheit/tools/vps/backup.py': 'b' * 64})
        with patch.object(tool, 'remote_call', return_value=response), \
             self.assertRaisesRegex(ValueError, 'server_differs_from_expected_inspect_private_record'):
            tool.record_server_hashes()
        self.assertFalse((self.work / 'permanent/server-before-hashes.json').exists())
        self.assertEqual(len(list((self.work / 'permanent').glob('server-hash-differences-*.json'))), 1)

    def test_record_stores_hashes_once_when_the_server_matches(self):
        self.ready()
        self.old_keys()
        with patch.object(tool, 'remote_call', return_value=self.record_response()) as call:
            result = tool.record_server_hashes()
        self.assertTrue(result['matchesExpected'])
        self.assertEqual(call.call_args.args[0], 'hashes')
        with patch.object(tool, 'remote_call') as call, self.assertRaisesRegex(ValueError, 'server_hashes_already_recorded'):
            tool.record_server_hashes()
        call.assert_not_called()

    def test_vps_requires_the_record_and_runs_only_once(self):
        self.ready()
        with patch.object(tool, 'remote_call') as call, self.assertRaisesRegex(ValueError, 'record_server_hashes_first'):
            tool.vps()
        call.assert_not_called()
        common.private_write(self.work / 'permanent/server-before-hashes.json', {'hashes': {'x': 'y'}})
        with patch.object(tool, 'remote_call', return_value={'permanent': True}) as call:
            self.assertTrue(tool.vps()['permanent'])
        self.assertEqual(call.call_args.args[1]['expectedHashes'], {'x': 'y'})
        with self.assertRaisesRegex(ValueError, 'already_applied'):
            tool.vps()

    def test_rollback_needs_an_applied_switch_and_carries_the_deadline(self):
        self.ready()
        with self.assertRaisesRegex(ValueError, 'nothing_to_roll_back'):
            tool.vps_rollback()
        common.private_write(self.work / 'permanent/vps-result.json', {'permanent': True})
        with patch.object(tool, 'remote_call', return_value={'rolledBack': True}) as call:
            self.assertTrue(tool.vps_rollback()['rolledBack'])
        self.assertEqual(call.call_args.args[1]['rollbackDeadlineEpoch'],
                         datetime(2026, 12, 31, 7, 30, tzinfo=timezone.utc).timestamp())

    def test_remote_call_keeps_only_a_private_error_on_failure(self):
        tool.prepare()
        failed = subprocess.CompletedProcess([], 1, b'', b'stopped')
        with patch.object(tool.subprocess, 'run', return_value=failed) as run, \
             self.assertRaisesRegex(ValueError, 'remote_vps_stopped_inspect_private_result'):
            tool.remote_call('apply', {'sources': {}}, 5, 'vps')
        command = run.call_args.args[0]
        self.assertEqual(command[0:1] + command[-1:][:0], ['ssh'])
        self.assertTrue(command[-1].startswith('python3 -I -c '))
        self.assertTrue(command[-1].endswith(' apply'))
        self.assertEqual(len(list((self.work / 'permanent').glob('vps-private-error-*.json'))), 1)

    def test_dated_timer_constants_match_the_end_timers(self):
        self.assertTrue(tool.ROLLBACK_DEADLINE.startswith('2026-12-31T07:30'))
        self.assertLess(common.timestamp(tool.ROLLBACK_DEADLINE), common.timestamp(ENDS_AT))


class CommandLineTests(unittest.TestCase):
    def test_work_override_is_refused_for_server_modes(self):
        for mode in ('vps', 'aws', 'record-server-hashes', 'vps-rollback'):
            with self.subTest(mode=mode):
                result = subprocess.run([sys.executable, '-I', tool.__file__, mode, '--work', '/nonexistent'],
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stderr)['safeCode'], 'work_override_is_local_only')

    def test_dry_run_needs_a_prepared_plan_in_a_synthetic_work_directory(self):
        with tempfile.TemporaryDirectory(prefix='sikkerheit-cli-') as folder:
            result = subprocess.run([sys.executable, '-I', tool.__file__, 'vps-dry-run', '--work', folder],
                                    capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertIn('stopped', json.loads(result.stderr))


if __name__ == '__main__':
    unittest.main()
