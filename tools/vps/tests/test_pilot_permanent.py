from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup
import pilot_common as common
import pilot_guard
import pilot_watch


NOW = datetime.now(timezone.utc)


def window_plan():
    return {'format': 'sikkerheit-company-storage-v1', 'startsAt': '2026-10-22T08:37:31+00:00',
            'endsAt': '2026-12-31T08:37:31+00:00', 'recoveryUntil': '2027-01-31T08:37:31+00:00',
            'accountId': common.ACCOUNT, 'journalBucket': common.AWS_BUCKET, 'region': 'eu-north-1',
            'backupBucket': common.B2_BUCKET, 'backupPrefix': common.PREFIX, 'maxAccountBytes': 8_000_000_000,
            'uploadReserveBytes': 256_000_000, 'maxPayloadBytes': 64_000_000, 'maxActiveRepositoryBytes': 128_000_000,
            'extension': {'approvedBy': 'owner', 'approvedOn': '2026-11-01'}}


def permanent_plan(**changes):
    value = {key: item for key, item in window_plan().items() if key not in ('endsAt', 'recoveryUntil', 'extension')}
    value.update(format=common.PERMANENT_FORMAT, permanent=True, maxPayloadBytes=common.PERMANENT_MAX_PAYLOAD_BYTES,
                 maxActiveRepositoryBytes=common.PERMANENT_MAX_REPOSITORY_BYTES,
                 approval={'approvedBy': 'owner', 'approvedOn': '2026-11-08', 'previousEndsAt': '2026-12-31T08:37:31+00:00',
                           'previousRecoveryUntil': '2027-01-31T08:37:31+00:00'})
    value.update(changes)
    return value


def private(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return path


class Temporary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sikkerheit-permanent-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()


class PlanFormatTests(Temporary):
    def use_work(self):
        work = self.root / 'work'
        patcher = patch.multiple(common, WORK=work, EXTENSION=work / 'extension/pilot-plan.json',
                                 PERMANENT=work / 'permanent/pilot-plan.json')
        patcher.start()
        self.addCleanup(patcher.stop)
        return work

    def test_permanent_plan_has_no_dates_and_is_returned_over_the_extension(self):
        work = self.use_work()
        original = {**window_plan(), 'endsAt': '2026-11-05T08:37:31+00:00', 'recoveryUntil': '2026-12-31T08:37:31+00:00'}
        original.pop('extension')
        private(work / 'pilot-plan.json', original)
        private(work / 'extension/pilot-plan.json', window_plan())
        self.assertEqual(common.plan()['endsAt'], '2026-12-31T08:37:31+00:00')
        private(work / 'permanent/pilot-plan.json', permanent_plan())
        effective = common.plan()
        self.assertTrue(common.is_permanent(effective))
        self.assertNotIn('endsAt', effective)
        self.assertNotIn('recoveryUntil', effective)

    def test_refused_when_not_exactly_the_approved_permanent_shape(self):
        previous = window_plan()
        for changes in ({'permanent': False}, {'endsAt': '2030-01-01T00:00:00+00:00'}, {'approval': {}},
                        {'format': 'x'}, {'backupPrefix': 'other/'}, {'accountId': '1'},
                        {'maxAccountBytes': 9_000_000_000}, {'uploadReserveBytes': 1},
                        {'maxActiveRepositoryBytes': common.PERMANENT_MAX_REPOSITORY_BYTES + 1},
                        {'maxPayloadBytes': common.PERMANENT_MAX_PAYLOAD_BYTES + 1}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, 'permanent_plan_mismatch'):
                common.permanent_plan(previous, permanent_plan(**changes))

    def test_limits_keep_the_owner_values(self):
        self.assertEqual(common.MAX_ACCOUNT_BYTES, 8_000_000_000)
        self.assertEqual(common.MIN_UPLOAD_RESERVE_BYTES, 256_000_000)
        self.assertLessEqual(common.PERMANENT_MAX_REPOSITORY_BYTES + common.MIN_UPLOAD_RESERVE_BYTES, common.MAX_ACCOUNT_BYTES)
        self.assertLessEqual(common.PERMANENT_MAX_PAYLOAD_BYTES, common.MIN_UPLOAD_RESERVE_BYTES)
        # A weekly read rotation keeps the daily download under the B2 free 1 GB/day.
        self.assertLess(common.PERMANENT_MAX_REPOSITORY_BYTES / 7, 1_000_000_000)

    def test_credential_expiry(self):
        future = (NOW + timedelta(days=1)).isoformat()
        past = (NOW - timedelta(days=1)).isoformat()
        self.assertTrue(common.credential_usable({'expiresAt': future}, NOW))
        self.assertFalse(common.credential_usable({'expiresAt': past}, NOW))
        self.assertFalse(common.credential_usable({}, NOW))
        self.assertFalse(common.credential_usable({'expiresAt': None}, NOW))
        self.assertTrue(common.credential_usable({'permanent': True, 'expiresAt': None}, NOW))
        self.assertFalse(common.credential_usable({'permanent': True, 'expiresAt': past}, NOW))


def account(plan_type='FREE', status='ACTIVE', credits_usd=100, expires='2027-04-18T00:00:00Z', account_id=common.ACCOUNT):
    value = {'accountId': account_id, 'accountPlanType': plan_type, 'accountPlanStatus': status}
    if credits_usd is not None:
        value['accountPlanRemainingCredits'] = {'amount': credits_usd, 'unit': 'USD'}
    if expires is not None:
        value['accountPlanExpirationDate'] = expires
    return value


INVENTORY = {'accountBytes': 60_000_000, 'pilotCurrentBytes': 40_000_000, 'versions': 300, 'bucketCount': 1,
             'unfinishedUploads': 0, 'requests': 3}


class GuardTests(Temporary):
    def setUp(self):
        super().setUp()
        self.credentials = self.root / 'backup-credentials'
        private(self.credentials / 'aws-monitor.json', {'AccessKeyId': 'a', 'SecretAccessKey': 'b'})
        private(self.credentials / 'b2-monitor.json', {'keyId': 'a', 'applicationKey': 'b'})

    def check(self, settings, plan_state=None, plan_error=None, inventory=INVENTORY):
        private(self.credentials / 'pilot-plan.json', settings)
        side_effect = plan_error if plan_error else None
        with patch.object(pilot_guard, 'account_plan', return_value=plan_state or account(), side_effect=side_effect), \
             patch.object(pilot_guard, 'usage', return_value=dict(inventory)):
            return pilot_guard.check(self.root)

    def test_free_plan_within_range_passes_without_warning(self):
        result = self.check(permanent_plan(), account(expires=(NOW + timedelta(days=120)).isoformat()))
        self.assertTrue(result['backupAllowed'])
        self.assertTrue(result['permanent'])
        self.assertEqual(result['warnings'], [])
        self.assertEqual(result['accountPlan']['type'], 'FREE')

    def test_paid_plan_without_credits_or_expiry_is_fine(self):
        result = self.check(permanent_plan(), account('PAID', credits_usd=None, expires=None))
        self.assertTrue(result['backupAllowed'])
        self.assertEqual(result['warnings'], [])
        self.assertIsNone(result['accountPlan']['expiresAt'])

    def test_credits_are_not_a_gate(self):
        self.assertTrue(self.check(permanent_plan(), account(credits_usd=0))['backupAllowed'])

    def test_free_plan_near_expiry_is_reported_with_date_and_days_left(self):
        expires = (NOW + timedelta(days=30)).isoformat()
        result = self.check(permanent_plan(), account(expires=expires))
        self.assertTrue(result['backupAllowed'])
        warning = next(w for w in result['warnings'] if w['code'] == 'aws_free_plan_ending')
        self.assertEqual(warning['expiresAt'], pilot_guard.expiry_value(expires).isoformat())
        self.assertIn(warning['daysLeft'], (29, 30))

    def test_expired_free_plan_still_allows_backups_and_warns(self):
        expired = (NOW - timedelta(days=2)).isoformat()
        result = self.check(permanent_plan(), account(status='EXPIRED', expires=expired))
        self.assertTrue(result['backupAllowed'])
        self.assertEqual({w['code'] for w in result['warnings']}, {'aws_free_plan_ending', 'aws_plan_not_active'})

    def test_unknown_plan_values_warn(self):
        self.assertEqual({w['code'] for w in self.check(permanent_plan(), account('BUSINESS'))['warnings']}, {'aws_plan_type_unknown'})
        self.assertIn('aws_free_plan_credits_low', {w['code'] for w in self.check(permanent_plan(), account(credits_usd=3))['warnings']})
        self.assertIn('aws_free_plan_expiry_unknown', {w['code'] for w in self.check(permanent_plan(), account(expires=None))['warnings']})

    def test_unreadable_aws_plan_never_stops_backups(self):
        result = self.check(permanent_plan(), plan_error=TimeoutError('private'))
        self.assertTrue(result['backupAllowed'])
        self.assertEqual(result['warnings'], [{'code': 'aws_plan_unreadable', 'errorType': 'TimeoutError'}])
        self.assertFalse(result['accountPlan']['read'])

    def test_a_foreign_aws_account_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'aws_account_mismatch'):
            self.check(permanent_plan(), account(account_id='111111111111'))

    def test_capacity_margin_still_closes_the_gate(self):
        full = {**INVENTORY, 'accountBytes': 8_000_000_000 - 256_000_000 + 1}
        with self.assertRaisesRegex(ValueError, 'backup_capacity_gate_closed'):
            self.check(permanent_plan(), inventory=full)
        over = {**INVENTORY, 'pilotCurrentBytes': common.PERMANENT_MAX_REPOSITORY_BYTES + 1}
        with self.assertRaisesRegex(ValueError, 'backup_capacity_gate_closed'):
            self.check(permanent_plan(), inventory=over)

    def test_the_new_limit_applies_above_the_old_128_mb(self):
        large = {**INVENTORY, 'pilotCurrentBytes': 2_000_000_000, 'accountBytes': 2_000_000_000}
        self.assertTrue(self.check(permanent_plan(), inventory=large)['backupAllowed'])

    def test_usage_warnings_are_reported_before_the_limit(self):
        high = {**INVENTORY, 'pilotCurrentBytes': 5_000_000_000, 'accountBytes': 5_000_000_000 + 1_500_000_000, 'requests': 16, 'versions': 14000}
        result = self.check(permanent_plan(), inventory=high)
        self.assertEqual({w['code'] for w in result['warnings']}, {'repository_usage_high', 'account_usage_high', 'inventory_budget_high'})

    def test_changed_permanent_settings_are_refused(self):
        for changes in ({'backupBucket': 'other'}, {'maxActiveRepositoryBytes': 9_000_000_000}, {'approval': {'approvedBy': 'x'}}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, 'guard_settings_refused'):
                self.check(permanent_plan(**changes))

    def test_the_window_format_keeps_its_gates(self):
        running = {**window_plan(), 'startsAt': (NOW - timedelta(days=9)).isoformat(),
                   'endsAt': (NOW + timedelta(days=61)).isoformat(),
                   'recoveryUntil': (NOW + timedelta(days=92)).isoformat()}
        self.assertTrue(self.check(running, account(expires=(NOW + timedelta(days=161)).isoformat()))['backupAllowed'])
        for state in (account('PAID'), account(credits_usd=10), account(expires=(NOW + timedelta(days=1)).isoformat())):
            with self.subTest(state=state), self.assertRaisesRegex(ValueError, 'free_plan_gate_closed'):
                self.check(running, state)
        over_old_limit = {**INVENTORY, 'pilotCurrentBytes': 128_000_001}
        with self.assertRaisesRegex(ValueError, 'backup_capacity_gate_closed'):
            self.check(running, account(expires=(NOW + timedelta(days=161)).isoformat()), inventory=over_old_limit)
        closed = {**running, 'endsAt': (NOW - timedelta(minutes=1)).isoformat(), 'startsAt': (NOW - timedelta(days=70)).isoformat()}
        with self.assertRaisesRegex(ValueError, 'pilot_window_closed'):
            self.check(closed)


HEALTHY_SERVICE = {'report_failed': 0, 'report_stuck': 0, 'job_failed': 0, 'job_backlog': 0, 'tenants_active': 1,
                   'tenants_fresh': 1, 'devices_recent': 4, 'devices_live': 2, 'weekly_missing': 0, 'monthly_missing': 0}


class WatchTests(Temporary):
    def operations(self, running=True):
        self.calls = []
        def compose(*args):
            self.calls.append(args)
            return SimpleNamespace(stdout=b'x' * 64 if running else b'')
        return SimpleNamespace(root=self.root, lock=lambda: nullcontext(), compose=compose)

    def run_watch(self, plan, *, guard=None, guard_error=None, backup_ok=True, service='success', running=True, end=False,
                  counts=None):
        private(self.root / 'backup-credentials/pilot-plan.json', plan)
        (self.root / 'backups').mkdir(exist_ok=True)
        ops = self.operations(running)
        with patch.object(pilot_watch, 'Operations', return_value=ops), \
             patch.object(pilot_watch, 'check', return_value=guard or {'warnings': []}, side_effect=guard_error), \
             patch.object(pilot_watch, 'healthy', return_value=backup_ok), \
             patch.object(pilot_watch, 'backup_service_result', return_value=service), \
             patch.object(pilot_watch.service_health, 'read', return_value=counts or HEALTHY_SERVICE):
            return pilot_watch.watch(self.root, end)

    def assert_never_stopped(self):
        self.assertNotIn(('stop', 'app'), self.calls)

    def test_healthy_permanent_watch(self):
        warning = {'code': 'aws_free_plan_ending', 'daysLeft': 5}
        report = self.run_watch(permanent_plan(), guard={'warnings': [warning]})
        self.assertTrue(report['healthy'])
        self.assertFalse(report['failClosed'])
        self.assertEqual(report['warnings'], [warning])
        self.assertEqual(report['problems'], [])
        self.assert_never_stopped()
        self.assertEqual(json.loads((self.root / 'backups/pilot-watch.json').read_text())['healthy'], True)

    def test_guard_failure_is_reported_and_the_app_keeps_running(self):
        report = self.run_watch(permanent_plan(), guard_error=ValueError('backup_capacity_gate_closed'))
        self.assertFalse(report['healthy'])
        self.assertEqual(report['reason'], 'backup_capacity_gate_closed')
        self.assert_never_stopped()

    def test_every_problem_is_listed_and_none_stops_the_service(self):
        report = self.run_watch(permanent_plan(), guard_error=TimeoutError('private'), backup_ok=False,
                                service='exit-code', running=False)
        self.assertEqual(report['problems'], ['TimeoutError', 'backup_missing_failed_or_older_than_26h',
                                              'backup_service_failed', 'app_not_running'])
        self.assertFalse(report['appRunning'])
        self.assert_never_stopped()

    def test_service_failures_are_problems_and_the_app_keeps_running(self):
        report = self.run_watch(permanent_plan(), counts={**HEALTHY_SERVICE, 'report_failed': 1, 'devices_live': 0})
        self.assertFalse(report['healthy'])
        self.assertEqual(report['problems'], ['service_report_failed', 'service_agents_silent'])
        self.assertEqual(report['reason'], 'service_report_failed')
        self.assertEqual(report['service']['report_failed'], 1)
        self.assert_never_stopped()

    def test_an_unreadable_database_is_a_problem_not_a_crash(self):
        private(self.root / 'backup-credentials/pilot-plan.json', permanent_plan())
        (self.root / 'backups').mkdir(exist_ok=True)
        with patch.object(pilot_watch, 'Operations', return_value=self.operations()), \
             patch.object(pilot_watch, 'check', return_value={'warnings': []}), \
             patch.object(pilot_watch, 'healthy', return_value=True), \
             patch.object(pilot_watch, 'backup_service_result', return_value='success'), \
             patch.object(pilot_watch.service_health, 'read', side_effect=RuntimeError('private')):
            report = pilot_watch.watch(self.root)
        self.assertEqual(report['problems'], ['service_health_unreadable'])
        self.assertNotIn('private', json.dumps(report))
        self.assert_never_stopped()

    def test_end_mode_is_refused_on_a_permanent_plan(self):
        with patch.object(pilot_watch, 'subprocess') as process, self.assertRaisesRegex(ValueError, 'end_refused_permanent_plan'):
            self.run_watch(permanent_plan(), end=True)
        process.run.assert_not_called()

    def test_an_unreadable_plan_does_not_stop_the_app(self):
        (self.root / 'backups').mkdir()
        ops = self.operations()
        with patch.object(pilot_watch, 'Operations', return_value=ops), \
             patch.object(pilot_watch, 'check', side_effect=ValueError('private_file_required')), \
             patch.object(pilot_watch, 'healthy', return_value=True), \
             patch.object(pilot_watch, 'backup_service_result', return_value='success'):
            report = pilot_watch.watch(self.root)
        self.assertFalse(report['healthy'])
        self.assert_never_stopped()

    def test_the_window_plan_still_fails_closed(self):
        report = self.run_watch(window_plan(), guard_error=ValueError('pilot_window_closed'), running=False)
        self.assertTrue(report['failClosed'])
        self.assertIn(('stop', 'app'), self.calls)
        self.assertEqual(report['reason'], 'pilot_window_closed')

    def test_exit_code_reports_an_unhealthy_permanent_watch(self):
        private(self.root / 'backup-credentials/pilot-plan.json', permanent_plan())
        (self.root / 'backups').mkdir(exist_ok=True)
        (self.root / 'backup-credentials/config.json').write_text('{}')
        (self.root / 'backups/status.json').write_text('{}')
        script = Path(pilot_watch.__file__)
        env = {**os.environ, 'PATH': '/nonexistent'}
        result = subprocess.run([sys.executable, '-I', str(script), '--root', str(self.root)], capture_output=True, env=env, timeout=30)
        self.assertEqual(result.returncode, 1)
        body = json.loads(result.stdout)
        self.assertFalse(body['healthy'])
        self.assertFalse(body['failClosed'])
        self.assertEqual(body['appStarted'], False)
        self.assertIsNone(body['appRunning'])
        self.assertIn('backup_status_unreadable', body['problems'])


class BackupOrderTests(Temporary):
    def setUp(self):
        super().setUp()
        from archive import PAYLOAD_DIRECTORIES, private_directory
        for name in (*PAYLOAD_DIRECTORIES, 'backup-credentials', 'backups'):
            private_directory(self.root / name)
        credentials = self.root / 'backup-credentials'
        (credentials / 'password').write_text('private-test-password')
        (credentials / 'password').chmod(0o600)
        repository = 's3:https://s3.eu-central-003.backblazeb2.com/' + common.B2_BUCKET + '/' + common.PREFIX.rstrip('/')
        (credentials / 'config.json').write_text(json.dumps({'repository': repository, 'pilotGuard': True}))
        self.writer = {'keyId': 'k', 'applicationKey': 's', 'bucket': common.B2_BUCKET, 'prefix': common.PREFIX,
                       'endpoint': 'https://s3.eu-central-003.backblazeb2.com', 'expiresAt': None, 'permanent': True}
        private(credentials / 'b2-writer.json', self.writer)
        private(credentials / 'pilot-plan.json', permanent_plan())
        self.calls = []
        self.fail_on = None
        runner = patch('backup.run', side_effect=self.docker)
        runner.start()
        self.addCleanup(runner.stop)
        guard = patch('pilot_guard.check', return_value={'backupAllowed': True})
        guard.start()
        self.addCleanup(guard.stop)

    def operations(self):
        ops = backup.Operations(self.root, 'sikkerheit-test')
        ops.compose = self.compose
        ops.restic = self.restic
        return ops

    def docker(self, command, **_):
        self.calls.append(tuple(command[1:]))
        return subprocess.CompletedProcess(command, 0, b'')

    def compose(self, *args, stdout=subprocess.PIPE):
        self.calls.append(args)
        if args[0] == 'exec':
            stdout.write(b'PGDMP-valid-unit-fixture')
        return subprocess.CompletedProcess(args, 0, (b'a' * 64) if args[0] == 'ps' else b'')

    def restic(self, *args, stdout=subprocess.PIPE):
        self.calls.append(args)
        if args[0] == self.fail_on:
            raise subprocess.CalledProcessError(1, ['restic'])
        return subprocess.CompletedProcess(args, 0, json.dumps({'message_type': 'summary', 'snapshot_id': 'a' * 64}).encode())

    def verbs(self):
        return [call[0] for call in self.calls]

    def test_permanent_backup_restarts_the_app_before_the_upload(self):
        self.assertEqual(self.operations().backup(), 'a' * 64)
        verbs = self.verbs()
        self.assertLess(verbs.index('stop'), verbs.index('exec'))
        self.assertLess(verbs.index('exec'), verbs.index('start'))
        self.assertLess(verbs.index('start'), verbs.index('backup'))
        self.assertEqual(verbs.count('start'), 1)
        self.assertEqual(self.calls[verbs.index('start')], ('start', 'a' * 64))
        check = next(call for call in self.calls if call[0] == 'check')
        self.assertRegex(check[1], r'^--read-data-subset=[1-7]/7$')
        self.assertEqual(json.loads((self.root / 'backups/status.json').read_text())['state'], 'verified')

    def test_failed_upload_after_restart_leaves_the_service_up(self):
        self.fail_on = 'backup'
        with self.assertRaises(subprocess.CalledProcessError):
            self.operations().backup()
        self.assertEqual(self.verbs().count('start'), 1)
        self.assertEqual(json.loads((self.root / 'backups/status.json').read_text())['state'], 'failed')

    def test_dump_failure_still_restarts_the_app_once(self):
        ops = self.operations()
        def compose(*args, stdout=subprocess.PIPE):
            if args[0] == 'exec':
                raise subprocess.CalledProcessError(1, ['pg_dump'])
            return self.compose(*args, stdout=stdout)
        ops.compose = compose
        with self.assertRaises(subprocess.CalledProcessError):
            ops.backup()
        self.assertEqual(self.verbs().count('start'), 1)

    def test_failed_restart_is_retried_once_and_recorded(self):
        attempts = []
        def failing(command, **_):
            attempts.append(command)
            raise subprocess.CalledProcessError(1, command)
        with patch('backup.run', side_effect=failing), self.assertRaises(subprocess.CalledProcessError):
            self.operations().backup()
        self.assertEqual(len(attempts), 2)
        self.assertEqual(json.loads((self.root / 'backups/status.json').read_text())['state'], 'service_restart_failed')

    def test_integrity_rotation_covers_every_group_in_a_week(self):
        monday = datetime(2026, 11, 9, tzinfo=timezone.utc)
        seen = {backup.integrity_arguments(True, monday + timedelta(days=d))[0] for d in range(7)}
        self.assertEqual(seen, {'--read-data-subset=' + str(n) + '/7' for n in range(1, 8)})
        self.assertEqual(backup.integrity_arguments(False, monday), ('--read-data',))

    def test_window_plan_keeps_the_old_order(self):
        private(self.root / 'backup-credentials/pilot-plan.json', window_plan())
        self.writer.update(expiresAt=(NOW + timedelta(days=1)).isoformat())
        self.writer.pop('permanent')
        private(self.root / 'backup-credentials/b2-writer.json', self.writer)
        self.operations().backup()
        verbs = self.verbs()
        self.assertLess(verbs.index('check'), verbs.index('start'))
        self.assertEqual(next(c for c in self.calls if c[0] == 'check')[1], '--read-data')

    def test_expired_or_dateless_writer_key_is_refused(self):
        credentials = self.root / 'backup-credentials/b2-writer.json'
        for changes in ({'permanent': False}, {'expiresAt': (NOW - timedelta(days=1)).isoformat(), 'permanent': False}):
            with self.subTest(changes=changes):
                private(credentials, {**self.writer, **changes})
                with self.assertRaises(ValueError):
                    backup.Operations(self.root, 'sikkerheit-test')

    def test_terminate_signal_runs_the_cleanup_path(self):
        with self.assertRaisesRegex(ValueError, 'backup_terminated_by_signal_15'):
            backup.terminated(15, None)


class B2KeyTests(Temporary):
    def setUp(self):
        super().setUp()
        import pilot_b2
        self.b2 = pilot_b2
        self.created = []
        self.expiry = None
        self.work = self.root / 'work'
        self.work.mkdir()
        self.storage = {'apiUrl': 'https://api003.backblazeb2.com', 's3ApiUrl': 'https://s3.eu-central-003.backblazeb2.com',
                        'allowed': {'capabilities': ['writeKeys'], 'buckets': None, 'namePrefix': None}}

    def request(self, host, operation, token, payload=None, **kwargs):
        if operation == 'b2_list_buckets':
            return {'buckets': [{'bucketId': common.B2_ID, 'bucketName': common.B2_BUCKET, 'bucketType': 'allPrivate',
                                 'lifecycleRules': [], 'defaultServerSideEncryption': {'value': {'algorithm': 'AES256', 'mode': 'SSE-B2'}},
                                 'fileLockConfiguration': {'value': {'isFileLockEnabled': True}}}]}
        self.created.append(payload)
        key = {'applicationKeyId': 'id-' + payload['keyName'], 'applicationKey': 'secret', 'capabilities': payload['capabilities'],
               'bucketIds': payload.get('bucketIds'), 'namePrefix': payload.get('namePrefix')}
        if self.expiry is not None:
            key['expirationTimestamp'] = self.expiry
        return key

    def provision(self, plan):
        auth = {'accountId': 'acct', 'authorizationToken': 't', 'apiInfo': {'storageApi': self.storage}}
        with patch.object(self.b2, 'WORK', self.work), patch.object(self.b2, 'OUTPUT', 'b2-permanent'), \
             patch.object(self.b2, 'SUFFIX', 'permanent-20261108'), patch.object(self.b2, 'plan', return_value=plan), \
             patch.object(self.b2, 'authorize', return_value=auth), patch.object(self.b2, 'check_child'), \
             patch.object(self.b2, 'request', side_effect=self.request):
            self.b2.provision('owner-id', 'owner-secret')

    def test_permanent_keys_have_no_duration_and_are_recorded_without_expiry(self):
        self.provision(permanent_plan())
        self.assertEqual([p['keyName'] for p in self.created],
                         ['sikkerheit-company-pilot-' + k + '-permanent-20261108' for k in ('writer', 'recovery', 'monitor')])
        self.assertTrue(all('validDurationInSeconds' not in p for p in self.created))
        for kind in ('writer', 'monitor', 'recovery'):
            credential = common.private_json(self.work / 'b2-permanent' / (kind + '.json'))
            self.assertIsNone(credential['expiresAt'])
            self.assertTrue(credential['permanent'])
            self.assertTrue(common.credential_usable(credential, NOW))
            self.assertTrue(common.private_json(self.work / 'b2-permanent' / (kind + '.verified.json'))['neverExpires'])
        writer, recovery, monitor = self.created
        self.assertEqual((writer['namePrefix'], writer['bucketIds']), (common.PREFIX, [common.B2_ID]))
        self.assertEqual(recovery['capabilities'], ['listBuckets', 'listFiles', 'readFiles'])
        self.assertNotIn('bucketIds', monitor)

    def test_an_unexpected_expiry_from_b2_stops_provisioning(self):
        self.expiry = int(NOW.timestamp() * 1000) + 86400000
        with self.assertRaisesRegex(ValueError, 'created_key_scope_mismatch'):
            self.provision(permanent_plan())

    def test_expiring_keys_are_unchanged_for_window_plans(self):
        plan = {**window_plan(), 'endsAt': (NOW + timedelta(days=30)).isoformat(), 'recoveryUntil': (NOW + timedelta(days=60)).isoformat()}
        def timed(host, operation, token, payload=None, **kwargs):
            answer = self.request(host, operation, token, payload)
            if operation == 'b2_create_key':
                answer['expirationTimestamp'] = int(common.timestamp(plan['recoveryUntil' if 'recovery' in payload['keyName'] else 'endsAt']).timestamp() * 1000)
            return answer
        auth = {'accountId': 'acct', 'authorizationToken': 't', 'apiInfo': {'storageApi': self.storage}}
        with patch.object(self.b2, 'WORK', self.work), patch.object(self.b2, 'MAX_DAYS', 100), patch.object(self.b2, 'plan', return_value=plan), \
             patch.object(self.b2, 'authorize', return_value=auth), patch.object(self.b2, 'check_child'), patch.object(self.b2, 'request', side_effect=timed):
            self.b2.provision('owner-id', 'owner-secret')
        self.assertTrue(all(p['validDurationInSeconds'] > 0 for p in self.created))
        writer = common.private_json(self.work / 'b2/writer.json')
        self.assertEqual(writer['expiresAt'], common.timestamp(plan['endsAt']).isoformat())
        self.assertNotIn('permanent', writer)


class AwsPolicyTests(Temporary):
    def test_permanent_policy_is_the_same_scope_without_a_date(self):
        import pilot_aws
        with patch.object(pilot_aws, 'plan', return_value=window_plan()):
            dated = pilot_aws.policy('writer')
        with patch.object(pilot_aws, 'plan', return_value=permanent_plan()):
            permanent = pilot_aws.policy('writer')
        text = json.dumps(permanent)
        self.assertNotIn('aws:CurrentTime', text)
        self.assertNotIn('Condition', text)
        strip = lambda document: [{k: v for k, v in statement.items() if k != 'Condition'}
                                  for statement in document['Statement']
                                  if not (statement['Effect'] == 'Deny' and statement.get('Action') == '*')]
        self.assertEqual(strip(permanent), strip(dated))
        self.assertTrue(any(s.get('Action') == '*' and s['Effect'] == 'Deny' for s in dated['Statement']))
        self.assertIn('s3:*', text)
        self.assertIn(common.AWS_BUCKET, text)

    def test_free_plan_read_reports_any_plan_type_on_permanent(self):
        import pilot_aws
        with patch.object(pilot_aws, 'plan', return_value=permanent_plan()), \
             patch.object(pilot_aws, 'aws', return_value={'accountId': common.ACCOUNT, 'accountPlanType': 'PAID'}):
            self.assertEqual(pilot_aws.free_plan()['accountPlanType'], 'PAID')
        with patch.object(pilot_aws, 'plan', return_value=permanent_plan()), \
             patch.object(pilot_aws, 'aws', return_value={'accountId': '1'}), self.assertRaisesRegex(ValueError, 'aws_account_mismatch'):
            pilot_aws.free_plan()

    def test_one_shot_setup_refuses_a_permanent_plan(self):
        import pilot_aws
        import pilot_install
        with patch.object(pilot_aws.owner, 'check_owner'), patch.object(pilot_aws, 'plan', return_value=permanent_plan()), \
             self.assertRaisesRegex(ValueError, 'initial_setup_refused_on_permanent_plan'):
            pilot_aws.apply()
        with patch.object(pilot_install, 'plan', return_value=permanent_plan()), \
             patch.object(sys, 'argv', ['pilot_install.py', 'units']), \
             self.assertRaisesRegex(ValueError, 'initial_install_refused_on_permanent_plan'):
            pilot_install.main()

    def test_extension_tool_refuses_a_permanent_plan(self):
        import pilot_extend
        with patch.object(pilot_extend, 'plan', return_value=permanent_plan()), \
             self.assertRaisesRegex(ValueError, 'superseded_by_permanent_plan'):
            pilot_extend.vps(True)

    def test_permission_simulation_checks_the_far_future_instead_of_a_cutoff(self):
        import pilot_permissions
        moments = []
        def simulate(kind, at, resources, actions):
            moments.append(at)
            outside = 'sikkerheit-test-journal' in resources[0]
            decide = {'s3:GetObjectVersion': 'allowed', 's3:PutObject': 'allowed' if kind == 'writer' else 'explicitDeny'}
            return [{'EvalActionName': a, 'EvalDecision': 'explicitDeny' if outside else decide.get(a, 'explicitDeny')} for a in actions]
        output = self.root / 'simulation.json'
        with patch.object(pilot_permissions, 'plan', return_value=permanent_plan()), patch.object(pilot_permissions, 'simulate', side_effect=simulate):
            result = pilot_permissions.verify(output)
        self.assertGreater(max(moments) - min(moments), timedelta(days=3000))
        self.assertFalse(result['writer']['allActionsDeniedAfterCutoff'])
        self.assertIsNone(result['recovery']['cutoff'])
        self.assertTrue(output.exists())

    def test_a_date_left_in_the_policy_is_found_by_the_simulation(self):
        import pilot_permissions
        calls = []
        def simulate(kind, at, resources, actions):
            calls.append(at)
            future = at - NOW > timedelta(days=30)
            outside = 'sikkerheit-test-journal' in resources[0]
            decide = {'s3:GetObjectVersion': 'allowed', 's3:PutObject': 'allowed' if kind == 'writer' else 'explicitDeny'}
            return [{'EvalActionName': a, 'EvalDecision': 'explicitDeny' if future or outside else decide.get(a, 'explicitDeny')} for a in actions]
        with patch.object(pilot_permissions, 'plan', return_value=permanent_plan()), patch.object(pilot_permissions, 'simulate', side_effect=simulate), \
             self.assertRaisesRegex(ValueError, 'time_limited_policy_found'):
            pilot_permissions.verify(self.root / 'x.json')


class RecoveryToolTests(Temporary):
    def setUp(self):
        super().setUp()
        import pilot_recovery
        self.recovery = pilot_recovery
        self.work = self.root / 'work'
        patcher = patch.object(pilot_recovery, 'WORK', self.work)
        patcher.start()
        self.addCleanup(patcher.stop)

    def key(self, folder):
        private(self.work / folder / 'recovery.json', {'keyId': folder})
        private(self.work / folder / 'recovery.verified.json', {'scopeVerified': True})

    def test_newest_recovery_key_wins_and_the_old_path_still_works(self):
        self.key('b2')
        self.assertEqual(self.recovery.recovery_credential()['keyId'], 'b2')
        self.key('b2-extension')
        self.assertEqual(self.recovery.recovery_credential()['keyId'], 'b2-extension')
        self.key('b2-permanent')
        self.assertEqual(self.recovery.recovery_credential()['keyId'], 'b2-permanent')

    def test_no_recovery_key_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'recovery_key_missing'):
            self.recovery.recovery_credential()

    def test_limits_follow_the_plan(self):
        with patch.object(self.recovery, 'plan', return_value=window_plan()):
            self.assertEqual(self.recovery.repository_limits(), self.recovery.WINDOW_LIMITS)
        with patch.object(self.recovery, 'plan', return_value=permanent_plan()):
            limits = self.recovery.repository_limits()
        self.assertEqual(limits['bytes'], common.PERMANENT_MAX_REPOSITORY_BYTES)
        self.assertEqual(limits['archive'], common.PERMANENT_MAX_PAYLOAD_BYTES)
        self.assertGreaterEqual(limits['files'], 10_000)

    def page(self, keys, truncated, marker=''):
        body = ''.join(f'<Version><Key>{common.PREFIX}{k}</Key><VersionId>v-{k.replace("/", "-")}</VersionId><IsLatest>true</IsLatest><Size>10</Size></Version>'
                       for k in keys)
        tail = '<NextKeyMarker>' + marker + '</NextKeyMarker><NextVersionIdMarker>v</NextVersionIdMarker>' if truncated else ''
        return (b'<ListVersionsResult><IsTruncated>' + (b'true' if truncated else b'false') + b'</IsTruncated>' + tail.encode() + body.encode()
                + b'<DeleteMarker><Key>' + common.PREFIX.encode() + b'locks/a</Key><IsLatest>true</IsLatest></DeleteMarker></ListVersionsResult>')

    def test_version_listing_follows_all_pages_for_a_permanent_plan(self):
        pages = [self.page(['config'], True, 'data/aa'), self.page(['data/bb'], True, 'data/cc'), self.page(['snapshots/s'], False)]
        requests = []
        class Client:
            def request(_, method, query=None, maximum=0):
                requests.append(query)
                return 200, {}, pages.pop(0)
        with patch.object(self.recovery, 'plan', return_value=permanent_plan()):
            limits = self.recovery.repository_limits()
        names = [self.recovery.value(item, 'Key') for item in self.recovery.current_versions(Client(), limits)]
        self.assertEqual(names, [common.PREFIX + 'config', common.PREFIX + 'data/bb', common.PREFIX + 'snapshots/s'])
        self.assertEqual(requests[1]['key-marker'], 'data/aa')
        self.assertEqual(requests[1]['version-id-marker'], 'v')

    def test_a_window_plan_still_refuses_a_truncated_listing(self):
        class Client:
            def request(_, method, query=None, maximum=0):
                return 200, {}, self.page(['config'], True, 'x')
        with self.assertRaisesRegex(ValueError, 'inventory_exceeds_reviewed_bounds'):
            self.recovery.current_versions(Client(), self.recovery.WINDOW_LIMITS)


class RecoveryDownloadTests(Temporary):
    def test_a_permanent_plan_downloads_more_than_the_old_128_files_across_pages(self):
        import pilot_recovery
        work = self.root / 'work'
        recovery = self.root / 'recovery'
        recovery.mkdir()
        private(work / 'b2-permanent/recovery.json', {'keyId': 'id', 'applicationKey': 'k', 'bucket': common.B2_BUCKET, 'prefix': common.PREFIX})
        private(work / 'b2-permanent/recovery.verified.json', {'scopeVerified': True})
        names = ['config', 'snapshots/' + 'a' * 64] + ['data/aa/' + format(i, '064x') for i in range(140)]
        def body(keys, truncated, marker=''):
            items = ''.join('<Version><Key>' + common.PREFIX + k + '</Key><VersionId>v' + str(i) + '</VersionId><IsLatest>true</IsLatest><Size>4</Size></Version>'
                            for i, k in enumerate(keys))
            tail = '<NextKeyMarker>' + marker + '</NextKeyMarker><NextVersionIdMarker>v</NextVersionIdMarker>' if truncated else ''
            return ('<R><IsTruncated>' + ('true' if truncated else 'false') + '</IsTruncated>' + tail + items + '</R>').encode()
        pages = [body(names[:70], True, 'data/aa/x'), body(names[70:], False)]
        class Client:
            def __init__(self, *_):
                pass
            def request(self, method, key='', query=None, maximum=0):
                if key:
                    return 200, {}, b'data'
                return 200, {}, pages.pop(0)
        with patch.object(pilot_recovery, 'WORK', work), patch.object(pilot_recovery, 'RECOVERY', recovery), \
             patch.object(pilot_recovery, 'plan', return_value=permanent_plan()), patch.object(pilot_recovery, 'Client', Client), \
             patch.object(pilot_recovery, 'authorize', return_value={}), patch.object(pilot_recovery, 'check_child'):
            result = pilot_recovery.download('a' * 64)
        self.assertEqual(result['versionPinnedFiles'], 142)
        self.assertFalse(result['cloudWrites'])
        self.assertTrue((recovery / 'repository/config').exists())
        self.assertEqual(len(common.private_json(recovery / 'repository-manifest.json')['files']), 142)


class WatchHelperTests(unittest.TestCase):
    def test_backup_service_result_reads_systemd(self):
        done = subprocess.CompletedProcess([], 0, b'exit-code\n')
        with patch.object(pilot_watch.subprocess, 'run', return_value=done) as run:
            self.assertEqual(pilot_watch.backup_service_result(), 'exit-code')
        self.assertIn('--property=Result', run.call_args.args[0])
        with patch.object(pilot_watch.subprocess, 'run', side_effect=FileNotFoundError):
            self.assertIsNone(pilot_watch.backup_service_result())


class AteraStopAtTests(unittest.TestCase):
    def constants(self, *argv):
        source = (Path(__file__).resolve().parents[2] / 'pilot/atera_stopat_extension.py').read_text().split('\ndef run(')[0]
        namespace = {'__name__': 'atera_stopat_extension'}
        with patch.object(sys, 'argv', ['atera_stopat_extension.py', *argv]):
            exec(compile(source, 'atera_stopat_extension.py', 'exec'), namespace)
        return namespace

    def test_default_mode_is_unchanged(self):
        values = self.constants()
        self.assertEqual((values['OLD'], values['NEW']), ('2026-11-05T08:30:00+00:00', '2026-12-31T08:30:00+00:00'))
        self.assertEqual(values['ARTIFACT'].name, 'atera-stopat-20261101')

    def test_remove_mode_clears_the_date(self):
        values = self.constants('remove', 'dry')
        self.assertEqual((values['OLD'], values['NEW']), ('2026-12-31T08:30:00+00:00', ''))
        self.assertEqual(values['ARTIFACT'].name, 'atera-stopat-permanent-20261108')


if __name__ == '__main__':
    unittest.main()
