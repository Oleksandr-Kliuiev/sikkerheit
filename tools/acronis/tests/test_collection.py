from copy import deepcopy
import importlib.util
import json
from unittest.mock import Mock

from acronis_support import NOW, OTHER, PRIVATE, ROOT, OfflineCase, adapter, client, config, page, resource, settings, task


class CollectionTests(OfflineCase):
    def collect(self, tasks=None, conf=None, restored=None, resource_value=None):
        conf = config() if conf is None else conf
        api = Mock()
        api.get.side_effect = [resource(conf) if resource_value is None else resource_value,
                               page([task()] if tasks is None else tasks), *(restored or [])]
        return adapter.collect(conf, api, NOW)

    def test_success_snapshot_matches_contract_and_minimizes_raw_data(self):
        result = self.collect()
        self.assertEqual(config()['organizationId'], result['organizationId'])
        self.assertEqual('assurance-v1', result['schemaVersion'])
        self.assertEqual('acronis-atera', result['backup']['provider'])
        row = result['backup']['workloads'][0]
        self.assertEqual('2026-10-20T10:00:00.000000Z', row['lastSuccessAt'])
        self.assertEqual('success', row['lastAttemptStatus'])
        for field in ('retentionDays', 'immutable', 'lastRestoreTestAt'):
            self.assertIsNone(row[field])
        self.assertEqual('unknown', row['lastRestoreTestResult'])
        self.assertIsNone(result['mail'])
        self.assertNotIn(PRIVATE, json.dumps(result))
        self.assertNotIn(config()['acronisTenantId'], json.dumps(result))
        self.assertEqual(result['revision'], self.collect()['revision'])
        spec = importlib.util.spec_from_file_location('acronis_schema_check', ROOT / 'development-package/scripts/schema_check.py')
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        schema_file = ROOT / 'development-package/specs/openapi.json'
        schema = json.loads(schema_file.read_text())['components']['schemas']['AssuranceSnapshot']
        check.validate(result, schema, schema_file, schema_file.parent)

    def test_no_tasks_stays_unknown_and_does_not_invent_backups(self):
        row = self.collect([])['backup']['workloads'][0]
        self.assertIsNone(row['lastSuccessAt'])
        self.assertIsNone(row['lastAttemptAt'])
        self.assertEqual('unknown', row['lastAttemptStatus'])

    def test_resource_and_task_payloads_cannot_supply_unqualified_retention_or_restore(self):
        unqualified = {'retentionDays': 999, 'immutable': True, 'lastRestoreTestResult': 'success',
                       'lastRestoreTestAt': '2026-10-20T10:00:00Z'}
        result = self.collect([task(context=unqualified)], resource_value={**resource(), **unqualified})
        row = result['backup']['workloads'][0]
        self.assertIsNone(row['retentionDays'])
        self.assertIsNone(row['immutable'])
        self.assertIsNone(row['lastRestoreTestAt'])
        self.assertEqual('unknown', row['lastRestoreTestResult'])

    def test_new_failure_after_old_success_uses_completion_time(self):
        late_failure = task(2, code='error', startedAt='2026-10-20T08:30:00Z', completedAt='2026-10-20T11:00:00Z')
        row = self.collect([task(1), late_failure])['backup']['workloads'][0]
        self.assertEqual('2026-10-20T10:00:00.000000Z', row['lastSuccessAt'])
        self.assertEqual('2026-10-20T11:00:00.000000Z', row['lastAttemptAt'])
        self.assertEqual('failed', row['lastAttemptStatus'])

    def test_running_tasks_do_not_become_successful_backups(self):
        for state in ('enqueued', 'assigned', 'started', 'paused'):
            with self.subTest(state=state):
                row = self.collect([task(state=state)])['backup']['workloads'][0]
                self.assertEqual('running', row['lastAttemptStatus'])
                self.assertIsNone(row['lastSuccessAt'])

    def test_all_failure_codes_and_warnings_never_support_success(self):
        for code in ('error', 'warning', 'cancelled', 'abandoned', 'timedout'):
            with self.subTest(code=code):
                row = self.collect([task(code=code)])['backup']['workloads'][0]
                self.assertEqual('failed', row['lastAttemptStatus'])
                self.assertIsNone(row['lastSuccessAt'])
        for warnings, expected in [([{'message': PRIVATE}], 'failed'), ('invalid', 'unknown'), ([], 'success')]:
            with self.subTest(warnings=warnings):
                row = self.collect([task(result={'code': 'ok', 'warnings': warnings})])['backup']['workloads'][0]
                self.assertEqual(expected, row['lastAttemptStatus'])

    def test_unknown_result_or_conflicting_same_time_does_not_pass(self):
        for result in (None, {}, {'code': 'new-status'}):
            with self.subTest(result=result):
                row = self.collect([task(result=result)])['backup']['workloads'][0]
                self.assertEqual('unknown', row['lastAttemptStatus'])
                self.assertIsNone(row['lastSuccessAt'])
        row = self.collect([task(1), task(2, code='error')])['backup']['workloads'][0]
        self.assertEqual('unknown', row['lastAttemptStatus'])

    def test_resource_lookup_requires_exact_tenant_and_resource_identity(self):
        for change, code in [({'id': OTHER}, 'resource_identity_mismatch'),
                             ({'tenant_id': OTHER}, 'tenant_scope_mismatch'),
                             ({'tenant_id': None}, 'tenant_scope_mismatch')]:
            with self.subTest(change=change):
                self.assert_failure(self.collect, code, resource_value={**resource(), **change})

    def test_each_task_requires_exact_tenant_resource_and_type(self):
        for change, code in [({'tenant': {'uuid': OTHER}}, 'tenant_scope_mismatch'),
                             ({'tenant': {}}, 'tenant_scope_mismatch'),
                             ({'resource': {'id': OTHER}}, 'resource_scope_mismatch'),
                             ({'resource': None}, 'resource_scope_mismatch'),
                             ({'type': 'unqualified'}, 'unqualified_task_type')]:
            with self.subTest(change=change):
                self.assert_failure(self.collect, code, tasks=[task(**change)])

    def test_legacy_tenant_id_requires_explicit_mapping_and_all_identities_must_agree(self):
        conf = config()
        conf['acronisLegacyTenantId'] = '123456'
        for tenant in ({'id': '123456'}, {'id': '123456', 'uuid': conf['acronisTenantId']}):
            result = self.collect([task(tenant=tenant)], conf, resource_value={**resource(), 'tenant_id': '123456'})
            self.assertTrue(result['backup']['complete'])
        self.assert_failure(self.collect, 'tenant_scope_mismatch', tasks=[task(tenant={'id': '123456'})])
        for tenant in ({'id': '123456', 'uuid': OTHER}, {'id': '654321', 'uuid': conf['acronisTenantId']}):
            self.assert_failure(self.collect, 'tenant_scope_mismatch', tasks=[task(tenant=tenant)], conf=conf)

    def test_future_invalid_missing_and_reversed_times_are_rejected(self):
        cases = [({'completedAt': '2026-10-21T10:00:00Z'}, 'future_task_time'),
            ({'updatedAt': '2026-10-21T10:00:00Z'}, 'future_task_time'),
            ({'startedAt': 'not-a-time'}, 'invalid_utc_time'),
            ({'startedAt': None, 'enqueuedAt': None}, 'missing_or_inconsistent_task_time'),
            ({'completedAt': '2026-10-20T07:00:00Z'}, 'missing_or_inconsistent_task_time'),
            ({'completedAt': None}, 'missing_task_completion'), ({'state': 'new-state'}, 'unsupported_task_state')]
        for change, code in cases:
            with self.subTest(change=change):
                self.assert_failure(self.collect, code, tasks=[task(**change)])

    def test_verified_restore_requires_exact_completed_task_and_keeps_original_age(self):
        conf = config(restore=True)
        result = self.collect(conf=conf, restored=[task(91, kind='UserMailboxRestore')])
        row = result['backup']['workloads'][0]
        self.assertEqual('success', row['lastRestoreTestResult'])
        self.assertEqual('2026-10-20T10:00:00.000000Z', row['lastRestoreTestAt'])
        self.assertNotEqual(conf['workloads'][0]['restoreTests'][0]['verifiedAt'], row['lastRestoreTestAt'])

    def test_backup_and_unconfirmed_restore_never_create_test_proof(self):
        row = self.collect()['backup']['workloads'][0]
        self.assertEqual('unknown', row['lastRestoreTestResult'])
        self.assertIsNone(row['lastRestoreTestAt'])
        self.assert_failure(self.collect, 'unqualified_task_type', tasks=[task(91, kind='UserMailboxRestore')])

    def test_restore_with_wrong_id_type_tenant_resource_or_time_is_rejected(self):
        cases = [(task(92, kind='UserMailboxRestore'), 'restore_task_identity_mismatch'),
            (task(91), 'unqualified_task_type'),
            (task(91, kind='UserMailboxRestore', tenant={'uuid': OTHER}), 'tenant_scope_mismatch'),
            (task(91, kind='UserMailboxRestore', resource={'id': OTHER}), 'resource_scope_mismatch'),
            (task(91, kind='UserMailboxRestore', state='started'), 'restore_proof_not_completed_or_verified'),
            (task(91, kind='UserMailboxRestore', result={'code': 'unknown'}), 'restore_proof_not_completed_or_verified')]
        for restored, code in cases:
            with self.subTest(code=code):
                self.assert_failure(self.collect, code, conf=config(restore=True), restored=[restored])
        for verified in ('2026-10-20T09:30:00Z', '2099-01-01T00:00:00Z'):
            conf = config(restore=True)
            conf['workloads'][0]['restoreTests'][0]['verifiedAt'] = verified
            self.assert_failure(self.collect, 'restore_proof_not_completed_or_verified', conf=conf,
                                restored=[task(91, kind='UserMailboxRestore')])

    def test_api_failure_or_failed_content_verification_cannot_make_restore_success(self):
        for api_code, verified in (('error', 'success'), ('ok', 'failed'), ('warning', 'success')):
            conf = config(restore=True)
            conf['workloads'][0]['restoreTests'][0]['verificationResult'] = verified
            with self.subTest(api_code=api_code, verified=verified):
                row = self.collect(conf=conf, restored=[task(91, kind='UserMailboxRestore', code=api_code)])['backup']['workloads'][0]
                self.assertEqual('failed', row['lastRestoreTestResult'])

    def test_each_workload_is_fetched_and_bound_independently(self):
        conf = config()
        second = deepcopy(conf['workloads'][0])
        second.update({'id': 'second', 'resourceId': OTHER})
        conf['workloads'].append(second)
        api = Mock()
        api.get.side_effect = [resource(conf), page([task()]), resource(conf, 1),
                               page([task(2, resource={'id': OTHER}, code='error')])]
        rows = adapter.collect(conf, api, NOW)['backup']['workloads']
        self.assertEqual(['success', 'failed'], [r['lastAttemptStatus'] for r in rows])
        self.assertEqual(['m365-mailbox-pilot-01', 'second'], [r['id'] for r in rows])
        self.assertEqual(4, api.get.call_count)
