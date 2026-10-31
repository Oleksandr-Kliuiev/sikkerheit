"""Local bridge, isolation and operational proposals; all IDs and labels are synthetic."""
import contextlib
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from inventory_actions import action_plan
from inventory_bridge import PlanningError, prepare
from inventory_snapshots import read_snapshot
from plan_inventory import decode, demo_inputs, main
from reconciliation import reconcile

NOW = datetime(2026, 10, 17, 12, tzinfo=timezone.utc)
CANARY = 'SYNTHETIC-PRIVATE-CANARY-DO-NOT-COPY'


class InventoryPlanningTests(unittest.TestCase):
    def setUp(self):
        self.inputs = demo_inputs()

    def result(self, now=NOW, minimum='0.1.0'):
        document, metadata = prepare(**self.inputs, now=now)
        snapshot = read_snapshot(document)
        report = reconcile(snapshot, now, minimum)
        return document, report, action_plan(snapshot, report, metadata, now)

    def first_device(self):
        return self.inputs['sikkerheit']['organizations'][0]['pages'][0]['items'][0]

    def test_bridge_roundtrip_uses_actual_reconciler_and_no_automatic_identity(self):
        normalized, report, plan = self.result()
        self.assertTrue(report['comparisonComplete'])
        self.assertEqual(3, len(normalized['atera']['agents']))
        self.assertEqual(4, plan['summary']['proposedTasks'])
        self.assertEqual([50.0, 100.0], [org['mappingCoveragePercent'] for org in plan['organizations']])
        self.assertEqual('operator_asserted_not_independently_verified', plan['review']['identityAssurance'])
        for task in plan['tasks']:
            self.assertIsNone(task['owner'])
            self.assertIsNone(task['dueAt'])
            self.assertFalse(task['automaticActionAllowed'])
            self.assertTrue(task['humanReviewRequired'])
            self.assertEqual('proposed', task['status'])

    def test_same_names_never_create_a_binding_or_installation_claim(self):
        normalized, report, plan = self.result()
        self.assertEqual(2, len(normalized['deviceMappings']))
        candidate = next(issue for issue in report['issues'] if issue['kind'] == 'unlinked_agent')
        self.assertFalse(candidate['candidateIdentityConfirmed'])
        task = next(row for row in plan['tasks'] if row['agentId'] == 102)
        self.assertEqual('verify_binding', task['actionCode'])
        self.assertIn('does not prove', task['instruction'])

    def test_different_customer_agent_and_foreign_organization_device_are_refused(self):
        original = copy.deepcopy(self.inputs)
        self.inputs['bindings']['deviceMappings'][0]['agentId'] = '201'
        with self.assertRaisesRegex(PlanningError, 'binding_crosses_customer'): self.result()
        self.inputs = original
        foreign = self.inputs['sikkerheit']['organizations'][1]['pages'][0]['items'][0]['id']
        self.inputs['bindings']['deviceMappings'][0]['deviceId'] = foreign
        with self.assertRaisesRegex(PlanningError, 'binding_crosses_organization'): self.result()

    def test_missing_old_agent_still_requires_explicit_matching_customer_id(self):
        self.inputs['bindings']['deviceMappings'][0]['agentId'] = '999'
        self.assertIn('mapped_atera_agent_missing', self.result()[1]['summary']['issuesByKind'])
        self.inputs['bindings']['deviceMappings'][0]['customerId'] = '20'
        with self.assertRaisesRegex(PlanningError, 'binding_crosses_customer'): self.result()

    def test_duplicate_and_aliased_ids_are_rejected(self):
        original = copy.deepcopy(self.inputs)
        for value in (True, 101, '0101', '+101', '0', '1\n'):
            self.inputs = copy.deepcopy(original)
            self.inputs['atera']['agents'][0]['agentId'] = value
            with self.subTest(value=value), self.assertRaises(PlanningError): self.result()
        self.inputs = copy.deepcopy(original)
        self.inputs['atera']['agents'].append(copy.deepcopy(self.inputs['atera']['agents'][0]))
        with self.assertRaisesRegex(PlanningError, 'duplicate_agent_id'): self.result()
        self.inputs = copy.deepcopy(original)
        self.inputs['bindings']['deviceMappings'].append(copy.deepcopy(self.inputs['bindings']['deviceMappings'][0]))
        with self.assertRaisesRegex(PlanningError, 'device_mapping_not_one_to_one'): self.result()
        self.inputs = original
        self.inputs['bindings']['deviceMappings'][0]['deviceId'] = self.first_device()['id'].upper()
        with self.assertRaisesRegex(PlanningError, 'invalid_uuid'): self.result()

    def test_device_uuid_cannot_be_repeated_in_other_organization(self):
        self.inputs['sikkerheit']['organizations'][1]['pages'][0]['items'][0]['id'] = self.first_device()['id']
        with self.assertRaisesRegex(PlanningError, 'duplicate_device_id'): self.result()

    def test_unselected_clients_and_unknown_personal_fields_are_not_copied(self):
        self.inputs['bindings']['customerMappings'] = self.inputs['bindings']['customerMappings'][:1]
        self.inputs['bindings']['deviceMappings'] = self.inputs['bindings']['deviceMappings'][:1]
        self.inputs['atera']['agents'][2]['name'] = CANARY
        self.inputs['atera']['agents'][0]['loggedUser'] = CANARY
        self.first_device()['secret'] = CANARY
        normalized, report, plan = self.result()
        self.assertEqual(1, plan['review']['outsideScopeAgentsExcluded'])
        self.assertEqual(1, len(normalized['sikkerheit']['organizations']))
        self.assertNotIn(CANARY, json.dumps([normalized, report, plan]))

    def test_customer_scope_requires_known_one_to_one_customer_and_review(self):
        original = copy.deepcopy(self.inputs)
        self.inputs['bindings']['customerMappings'][0]['customerId'] = '999'
        with self.assertRaisesRegex(PlanningError, 'mapped_customer_not_in_export'): self.result()
        self.inputs = copy.deepcopy(original)
        self.inputs['bindings']['customerMappings'].append(copy.deepcopy(self.inputs['bindings']['customerMappings'][0]))
        with self.assertRaisesRegex(PlanningError, 'customer_mapping_not_one_to_one'): self.result()
        self.inputs = copy.deepcopy(original)
        self.inputs['bindings']['reviewedAt'] = (NOW + timedelta(minutes=6)).isoformat()
        with self.assertRaisesRegex(PlanningError, 'binding_review_in_future'): self.result()
        self.inputs = original
        self.inputs['bindings']['automaticallyConfirmed'] = True
        with self.assertRaisesRegex(PlanningError, 'invalid_bindings'): self.result()

    def test_nonfinal_page_is_unknown_and_repeated_cursor_is_invalid(self):
        page = self.inputs['sikkerheit']['organizations'][0]['pages'][0]
        page['items'], page['nextCursor'] = [], 'next'
        _document, report, plan = self.result()
        self.assertFalse(report['comparisonComplete'])
        self.assertNotIn('mapped_device_missing', report['summary']['issuesByKind'])
        self.assertIsNone(plan['organizations'][0]['mappingCoveragePercent'])
        self.inputs['sikkerheit']['organizations'][0]['pages'].append({'cursor': 'next', 'items': [], 'nextCursor': 'next'})
        with self.assertRaisesRegex(PlanningError, 'invalid_reconciliation_pages'): self.result()

    def test_stale_partial_or_future_sources_block_current_coverage_and_actions(self):
        original = copy.deepcopy(self.inputs)
        for source, change in [('atera', {'complete': False}), ('atera', {'capturedAt': '2026-10-01T12:00:00Z'}),
            ('sikkerheit', {'capturedAt': '2026-10-17T12:06:00Z'})]:
            self.inputs = copy.deepcopy(original)
            self.inputs[source].update(change)
            _document, report, plan = self.result()
            self.assertFalse(report['comparisonComplete'])
            self.assertTrue(all(row['mappingCoveragePercent'] is None for row in plan['organizations']))
            update = next(task for task in plan['tasks'] if task['actionCode'] == 'review_agent_update')
            refresh = next(task for task in plan['tasks'] if task['organizationId'] == update['organizationId']
                and task['actionCode'] == 'refresh_inventory' and task['agentId'] is None)
            self.assertIn(refresh['taskId'], update['blockedBy'])

    def test_identity_conflict_blocks_update_without_hiding_other_reasons(self):
        self.first_device()['identityState'], self.first_device()['agentVersion'] = 'identity_conflict', '0.0.1'
        plan = self.result()[2]
        conflict = next(task for task in plan['tasks'] if task['actionCode'] == 'investigate_identity')
        update = next(task for task in plan['tasks'] if task['agentId'] == 101 and task['actionCode'] == 'review_agent_update')
        self.assertEqual([conflict['taskId']], update['blockedBy'])
        self.assertEqual(0.0, plan['organizations'][0]['mappingCoveragePercent'])

    def test_empty_inventory_is_not_one_hundred_percent_coverage(self):
        self.inputs['atera']['agents'] = []
        plan = self.result()[2]
        self.assertTrue(plan['comparisonComplete'])
        self.assertTrue(all(org['emptyAteraInventory'] for org in plan['organizations']))
        self.assertTrue(all(org['mappingCoveragePercent'] is None for org in plan['organizations']))

    def test_tasks_stay_stable_across_label_and_capture_changes(self):
        before = self.result()[2]
        self.first_device()['displayName'] = 'RENAMED-SYNTHETIC'
        self.inputs['atera']['capturedAt'] = (NOW - timedelta(minutes=1)).isoformat()
        after = self.result()[2]
        self.assertEqual([row['taskId'] for row in before['tasks']], [row['taskId'] for row in after['tasks']])

    def test_candidate_list_is_bounded_with_an_explicit_total(self):
        page = self.inputs['sikkerheit']['organizations'][0]['pages'][0]
        for _ in range(30):
            page['items'].append({**self.first_device(), 'id': str(uuid4()), 'displayName': 'PC-02'})
        issue = next(row for row in self.result()[1]['issues'] if row['kind'] == 'unlinked_agent')
        self.assertEqual(20, len(issue['nameCandidates']))
        self.assertEqual(31, issue['nameCandidateCount'])
        self.assertTrue(issue['nameCandidatesTruncated'])
        self.assertFalse(issue['candidateIdentityConfirmed'])

    def test_duplicate_json_keys_and_nonfinite_constants_are_closed(self):
        for text in ('{"complete":true,"complete":false}', '{"unknown": NaN}', '{"unknown": Infinity}', '{'):
            with self.assertRaises(PlanningError): decode(text)


@unittest.skipUnless(os.name == 'posix', 'Local POSIX bundle integration; native Windows qualification pending')
class InventoryPlanningCliTests(unittest.TestCase):
    def run_cli(self, *arguments):
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error), \
                patch.object(socket.socket, 'connect', side_effect=AssertionError('network_not_allowed')):
            code = main(list(arguments))
        return code, output.getvalue(), error.getvalue()

    def sources(self, root, inputs=None):
        result = []
        for key, value in (inputs or demo_inputs()).items():
            path = root / (key + '.json')
            path.write_text(json.dumps(value))
            path.chmod(0o600)
            result.extend(['--' + key, str(path)])
        return result

    def test_demo_cli_produces_three_private_files_without_network_and_refuses_reuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / 'bundle'
            args = ['--demo', '--output-directory', str(bundle), '--as-of', NOW.isoformat(), '--minimum-agent-version', '0.1.0']
            code, output, error = self.run_cli(*args)
            self.assertEqual((0, ''), (code, error))
            self.assertTrue(json.loads(output)['syntheticDemo'])
            self.assertEqual(0o700, bundle.stat().st_mode & 0o777)
            self.assertEqual({'normalized.json', 'reconciliation.json', 'actions.json'}, {path.name for path in bundle.iterdir()})
            before = {path.name: path.read_bytes() for path in bundle.iterdir()}
            self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in bundle.iterdir()))
            self.assertEqual(1, self.run_cli(*args)[0])
            self.assertEqual(before, {path.name: path.read_bytes() for path in bundle.iterdir()})

    def test_real_file_path_strips_unknown_data_and_binds_content_fingerprints(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inputs = demo_inputs()
            inputs['atera']['apiKey'] = CANARY
            arguments = self.sources(root, inputs)
            bundle = root / 'bundle'
            code, output, error = self.run_cli(*arguments, '--output-directory', str(bundle), '--as-of', NOW.isoformat())
            self.assertEqual((0, ''), (code, error))
            content = ''.join(path.read_text() for path in bundle.iterdir())
            self.assertNotIn(CANARY, content + output + error)
            plan = json.loads((bundle / 'actions.json').read_text())
            self.assertFalse(plan['review']['syntheticDemo'])
            self.assertEqual(hashlib.sha256((root / 'atera.json').read_bytes()).hexdigest(),
                plan['review']['inputContentSha256']['atera'])
            self.assertEqual(inputs['atera'], json.loads((root / 'atera.json').read_text()))

    def test_stale_sources_write_diagnostics_and_exit_two_without_current_coverage(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / 'bundle'
            code, _output, error = self.run_cli('--demo', '--output-directory', str(bundle), '--as-of', '2026-10-25T12:00:00Z')
            self.assertEqual((2, ''), (code, error))
            self.assertFalse(json.loads((bundle / 'actions.json').read_text())['comparisonComplete'])

    def test_private_file_and_json_failure_roll_back_bundle_without_echoing_input_or_path(self):
        for failure in ('public', 'invalid-json', 'duplicate-key', 'oversized'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                arguments = self.sources(root)
                source = root / 'atera.json'
                if failure == 'public': source.chmod(0o644)
                elif failure == 'invalid-json': source.write_text(CANARY)
                elif failure == 'duplicate-key': source.write_text('{"private":"' + CANARY + '","complete":true,"complete":false}')
                else: source.write_bytes(b' ' * (10 * 1024 * 1024 + 1))
                bundle = root / CANARY
                code, output, error = self.run_cli(*arguments, '--output-directory', str(bundle), '--as-of', NOW.isoformat())
                self.assertEqual(1, code)
                self.assertFalse(bundle.exists())
                self.assertNotIn(CANARY, output + error)

    def test_invalid_selection_and_thresholds_fail_before_file_reads(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for extra in (['--atera', CANARY], ['--minimum-agent-version', CANARY], ['--stale-hours', '0']):
                code, output, error = self.run_cli('--demo', '--output-directory', str(root / 'bundle'), *extra)
                self.assertEqual(1, code)
                self.assertFalse((root / 'bundle').exists())
                self.assertNotIn(CANARY, output + error)

    def test_write_failure_removes_only_new_bundle_and_preserves_inputs(self):
        import plan_inventory
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = self.sources(root)
            original = (root / 'atera.json').read_bytes()
            original_write = plan_inventory.PrivateOutputs.write
            def fail_after_normalized(writer, key, value):
                if key == 'reconciliation':
                    raise OSError(CANARY)
                return original_write(writer, key, value)
            with patch.object(plan_inventory.PrivateOutputs, 'write', new=fail_after_normalized):
                code, output, error = self.run_cli(*arguments, '--output-directory', str(root / 'bundle'), '--as-of', NOW.isoformat())
            self.assertEqual(1, code)
            self.assertFalse((root / 'bundle').exists())
            self.assertEqual(original, (root / 'atera.json').read_bytes())
            self.assertNotIn(CANARY, output + error)


if __name__ == '__main__':
    unittest.main()
