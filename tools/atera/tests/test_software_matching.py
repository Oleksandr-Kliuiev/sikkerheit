"""Shared real .NET matching plus private local reporting. Synthetic installed software only."""
import contextlib
import copy
from datetime import timedelta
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

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_software import main
from inventory_bridge import PlanningError, moment
from software_demo import AS_OF, demo
from software_engine import DEFAULT_ENGINE, MATCHER_SOURCE, match_products
from software_inputs import read_catalog, read_inputs
from software_report import analyze

NOW = moment(AS_OF)
CANARY = 'SYNTHETIC-NOT-FOR-OUTPUT'


class SoftwareMatchingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not DEFAULT_ENGINE.is_file():
            raise AssertionError('Build tools/atera/SoftwareProbe first; these tests require the actual shared matcher.')

    def setUp(self):
        self.inventory, self.catalog, self.scope, self.org = demo()

    def report(self, now=NOW):
        inventory, catalog = read_inputs(self.inventory, self.scope, self.org), read_catalog(self.catalog)
        products = [product for device in inventory['devices'] for product in device['products']]
        matches = match_products(products, catalog['products'])
        return analyze(inventory, catalog, matches, now)

    def ready(self):
        for device in self.inventory['devices']:
            device['evidence']['products'] = [copy.deepcopy(self.inventory['devices'][0]['evidence']['products'][0])]
            device['evidence']['complete'] = True

    def test_shared_engine_distinguishes_outdated_current_ahead_and_unknown(self):
        report = self.report()
        self.assertEqual({'outdated': 2, 'current': 1, 'newer_than_catalog': 1, 'unknown': 4}, report['summary']['versionStatuses'])
        self.assertEqual('outdated_detected', report['assessmentStatus'])
        self.assertFalse(report['comparisonComplete'])
        self.assertEqual(2, report['summary']['proposedUpdates'])
        for row in report['proposals']:
            self.assertFalse(row['automaticActionAllowed'])
            self.assertIsNone(row['owner'])
            self.assertIsNone(row['dueAt'])
            self.assertNotEqual('Demo Ahead', row['name'])

    def test_numeric_order_and_zero_padding_use_real_server_implementation(self):
        self.ready()
        product = self.inventory['devices'][0]['evidence']['products'][0]
        for installed, latest, expected in [('1.9', '1.10', 'outdated'), ('1.10', '1.2', 'newer_than_catalog'),
            ('1.2.0', '1.2', 'current'), ('01.002', '1.2', 'current'), ('18446744073709551616', '1.0', 'unknown'),
            ('1.0-beta', '1.0', 'unknown'), ('١.٢', '1.2', 'unknown')]:
            product['version'], self.catalog['products'][0]['latestVersion'] = installed, latest
            with self.subTest(installed=installed):
                self.assertEqual(expected, self.report()['devices'][0]['products'][0]['versionStatus'])

    def test_names_publishers_and_architectures_are_never_guessed(self):
        self.ready()
        product = self.inventory['devices'][0]['evidence']['products'][0]
        original = copy.deepcopy(product)
        for changes in ({'name': 'Demo Browser ESR'}, {'publisher': 'Other Vendor'}, {'architecture': 'arm64'},
            {'architecture': 'unknown'}, {'name': 'Demo Brоwser'}):
            product.clear()
            product.update(original | changes)
            with self.subTest(changes=changes):
                self.assertEqual('unmapped', self.report()['devices'][0]['products'][0]['matchStatus'])
        product.update(original | {'name': 'demo browser', 'publisher': 'DEMO VENDOR'})
        self.assertEqual('matched', self.report()['devices'][0]['products'][0]['matchStatus'])

    def test_any_architecture_is_explicit_catalog_scope_and_not_detection(self):
        self.ready()
        self.inventory['devices'][0]['evidence']['products'][0]['architecture'] = 'unknown'
        self.catalog['products'][0]['architecture'] = 'any'
        row = self.report()['devices'][0]['products'][0]
        self.assertEqual('outdated', row['versionStatus'])
        self.assertIn('catalog_any_architecture_not_detection', row['reasons'])
        self.assertIn('installed_architecture_unknown', row['reasons'])

    def test_duplicate_and_overlapping_mappings_do_not_choose_first(self):
        self.ready()
        for duplicate in [copy.deepcopy(self.catalog['products'][0]), self.catalog['products'][0] | {'architecture': 'any'}]:
            self.catalog['products'].append(duplicate)
            row = self.report()['devices'][0]['products'][0]
            self.assertEqual(('ambiguous', 2, None, 'unknown'),
                (row['matchStatus'], row['matchCount'], row['latestVersion'], row['versionStatus']))
            self.catalog['products'].pop()

    def test_null_latest_and_unsupported_installed_versions_remain_unknown(self):
        self.ready()
        self.catalog['products'][0]['latestVersion'] = None
        report = self.report()
        self.assertEqual('unknown', report['assessmentStatus'])
        self.assertEqual([], report['proposals'])
        self.assertIn('version_not_comparable', report['devices'][0]['products'][0]['reasons'])

    def test_shared_parser_refuses_trailing_nul_even_though_dotnet_integer_parser_accepts_it(self):
        product = self.inventory['devices'][0]['evidence']['products'][0] | {'version': '1.2\0'}
        self.assertEqual('unknown', match_products([product], read_catalog(self.catalog)['products'])[0]['versionStatus'])

    def test_old_or_future_catalog_never_produces_current_update_advice(self):
        self.ready()
        for published in ('2026-10-01T00:00:00Z', '2026-10-17T12:00:01Z'):
            self.catalog['publishedAt'] = published
            report = self.report()
            self.assertFalse(report['comparisonComplete'])
            self.assertEqual([], report['proposals'])
            self.assertTrue(all(row['versionStatus'] == 'unknown' for device in report['devices'] for row in device['products']))

    def test_catalog_newer_than_the_observation_requires_a_new_scan(self):
        self.ready()
        self.inventory['devices'][0]['observedAt'] = '2026-10-17T10:00:00Z'
        row = self.report()['devices'][0]['products'][0]
        self.assertEqual('unknown', row['versionStatus'])
        self.assertIn('catalog_newer_than_observation', row['reasons'])

    def test_stale_scope_source_or_observation_blocks_update_proposals(self):
        self.ready()
        original_inventory, original_scope = copy.deepcopy(self.inventory), copy.deepcopy(self.scope)
        for change in ('scope', 'source', 'observation'):
            self.inventory, self.scope = copy.deepcopy(original_inventory), copy.deepcopy(original_scope)
            old = '2026-10-01T12:00:00Z'
            if change == 'scope': self.scope['sikkerheit']['capturedAt'] = old
            elif change == 'source':
                self.inventory['capturedAt'] = old
                for device in self.inventory['devices']: device['observedAt'] = old
            else:
                for device in self.inventory['devices']: device['observedAt'] = old
            report = self.report()
            self.assertEqual('unknown', report['assessmentStatus'])
            self.assertEqual([], report['proposals'])

    def test_partial_inventory_keeps_known_outdated_entries_without_a_full_pass(self):
        self.ready()
        self.inventory['complete'] = False
        self.inventory['devices'][0]['evidence']['complete'] = False
        report = self.report()
        self.assertFalse(report['comparisonComplete'])
        self.assertEqual('outdated_detected', report['assessmentStatus'])
        self.assertIn('inventory_snapshot_incomplete', report['reasons'])

    def test_empty_error_or_absent_observations_do_not_become_clean_results(self):
        self.ready()
        original = copy.deepcopy(self.inventory)
        for kind in ('empty', 'error', 'missing'):
            self.inventory = copy.deepcopy(original)
            if kind == 'empty':
                for device in self.inventory['devices']: device['evidence']['products'] = []
            elif kind == 'error':
                for device in self.inventory['devices']:
                    device['collectionStatus'], device['evidence'] = 'error', None
            else: self.inventory['devices'] = []
            report = self.report()
            self.assertEqual('unknown', report['assessmentStatus'])
            self.assertFalse(report['comparisonComplete'])
            if kind == 'missing': self.assertEqual(2, len(report['missingActiveDeviceIds']))

    def test_revoked_or_conflicting_registration_is_blocked(self):
        self.ready()
        registrations = self.scope['sikkerheit']['organizations'][0]['pages'][0]['items']
        registrations[0]['status'] = 'revoked'
        registrations[1]['identityState'] = 'identity_conflict'
        report = self.report()
        self.assertEqual([], report['proposals'])
        self.assertIn('registration_revoked', report['devices'][0]['reasons'])
        self.assertIn('device_identity_conflict', report['devices'][1]['reasons'])

    def test_wrong_organization_foreign_device_and_duplicate_device_are_refused(self):
        original = copy.deepcopy(self.inventory)
        self.inventory['organizationId'] = self.scope['customerMappings'][1]['organizationId']
        with self.assertRaisesRegex(PlanningError, 'organization_mismatch'): self.report()
        self.inventory = copy.deepcopy(original)
        self.inventory['devices'][0]['deviceId'] = self.scope['sikkerheit']['organizations'][1]['pages'][0]['items'][0]['id']
        with self.assertRaisesRegex(PlanningError, 'outside_scope'): self.report()
        self.inventory = original
        self.inventory['devices'].append(copy.deepcopy(self.inventory['devices'][0]))
        with self.assertRaisesRegex(PlanningError, 'duplicate_software_device'): self.report()

    def test_future_capture_inconsistent_observed_at_and_unknown_schema_fields_are_refused(self):
        self.inventory['devices'][0]['observedAt'] = (NOW + timedelta(minutes=1)).isoformat()
        with self.assertRaisesRegex(PlanningError, 'observed_after_capture'): self.report()
        self.inventory['devices'][0]['observedAt'] = AS_OF
        self.inventory['devices'][0]['evidence']['products'][0]['secret'] = CANARY
        with self.assertRaisesRegex(PlanningError, 'invalid_installed_product_fields'): self.report()

    def test_duplicate_entries_and_user_scope_are_counted_without_losing_distinct_versions(self):
        self.ready()
        products = self.inventory['devices'][0]['evidence']['products']
        products.extend([copy.deepcopy(products[0]), products[0] | {'scope': 'loaded_user'}, products[0] | {'version': '1.8'}])
        report = self.report()
        self.assertEqual(5, report['summary']['versionStatuses']['outdated'])
        self.assertEqual(4, report['summary']['proposedUpdates'])
        self.assertIn(2, [proposal['affectedEntries'] for proposal in report['proposals']])

    def test_engine_responses_cannot_hide_missing_or_duplicate_rows_or_stale_source(self):
        product = self.inventory['devices'][0]['evidence']['products'][0]
        valid = {'matcherSourceSha256': hashlib.sha256(MATCHER_SOURCE.read_bytes()).hexdigest(), 'matches': [
            {'productIndex': 0, 'catalogIndex': 0, 'matchCount': 1, 'matchStatus': 'matched', 'versionStatus': 'outdated'}]}
        for change in ('missing', 'index', 'hash', 'status'):
            response = copy.deepcopy(valid)
            if change == 'missing': response['matches'] = []
            elif change == 'index': response['matches'][0]['productIndex'] = -1
            elif change == 'hash': response['matcherSourceSha256'] = '0' * 64
            else: response['matches'][0]['versionStatus'] = 'safe'
            with patch('software_engine.subprocess.run', return_value=subprocess.CompletedProcess([], 0, json.dumps(response), CANARY)):
                with self.assertRaises(PlanningError): match_products([product], read_catalog(self.catalog)['products'])


@unittest.skipUnless(os.name == 'posix', 'Private file CLI qualified on local POSIX; Windows native pending')
class SoftwareCliTests(unittest.TestCase):
    def run_cli(self, *args):
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error), \
                patch.object(socket.socket, 'connect', side_effect=AssertionError('network_not_allowed')):
            code = main(list(args))
        return code, output.getvalue(), error.getvalue()

    def inputs(self, root):
        inventory, catalog, scope, org = demo()
        args = ['--organization-id', org]
        for key, value in [('inventory', inventory), ('catalog', catalog), ('device-scope', scope)]:
            path = root / (key + '.json')
            path.write_text(json.dumps(value))
            path.chmod(0o600)
            args.extend(['--' + key, str(path)])
        return args

    def test_real_demo_cli_writes_private_result_and_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.json'
            args = ['--demo', '--report', str(report), '--as-of', AS_OF]
            code, output, error = self.run_cli(*args)
            self.assertEqual((2, ''), (code, error))
            self.assertEqual(2, json.loads(output)['summary']['versionStatuses']['outdated'])
            self.assertEqual(0o600, report.stat().st_mode & 0o777)
            before = report.read_bytes()
            self.assertEqual(1, self.run_cli(*args)[0])
            self.assertEqual(before, report.read_bytes())

    def test_explicit_private_inputs_are_scoped_and_unknown_metadata_never_leaks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.inputs(root)
            scope = json.loads((root / 'device-scope.json').read_text())
            scope['sikkerheit']['organizations'][1]['pages'][0]['items'][0]['displayName'] = CANARY
            scope['secret'] = CANARY
            (root / 'device-scope.json').write_text(json.dumps(scope))
            report = root / 'report.json'
            code, output, error = self.run_cli(*args, '--report', str(report), '--as-of', AS_OF)
            self.assertEqual(2, code)
            self.assertNotIn(CANARY, output + error + report.read_text())
            self.assertFalse(json.loads(report.read_text())['inputReview']['syntheticDemo'])

    def test_incomplete_source_is_exit_two_while_complete_version_comparison_is_exit_zero(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.inputs(root)
            path = root / 'inventory.json'
            inventory = json.loads(path.read_text())
            for device in inventory['devices']:
                device['evidence']['products'] = [copy.deepcopy(inventory['devices'][0]['evidence']['products'][0])]
                device['evidence']['complete'] = True
            path.write_text(json.dumps(inventory))
            code, output, error = self.run_cli(*args, '--report', str(root / 'complete.json'), '--as-of', AS_OF)
            self.assertEqual((0, ''), (code, error))
            self.assertTrue(json.loads(output)['comparisonComplete'])

    def test_bad_json_public_input_and_engine_failure_roll_back_without_private_errors(self):
        for failure in ('json', 'public', 'engine'):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                args = self.inputs(root)
                if failure == 'json': (root / 'inventory.json').write_text(CANARY)
                if failure == 'public': (root / 'inventory.json').chmod(0o644)
                report = root / CANARY
                with contextlib.ExitStack() as stack:
                    if failure == 'engine': stack.enter_context(patch('software_engine.subprocess.run', side_effect=subprocess.TimeoutExpired(CANARY, 30)))
                    code, output, error = self.run_cli(*args, '--report', str(report), '--as-of', AS_OF)
                self.assertEqual(1, code)
                self.assertFalse(report.exists())
                self.assertNotIn(CANARY, output + error)

    def test_invalid_mixed_arguments_and_age_limits_fail_before_report_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.json'
            for extra in (['--inventory', CANARY], ['--max-catalog-age-days', '31'], ['--max-inventory-age-hours', '0']):
                code, output, error = self.run_cli('--demo', '--report', str(report), *extra)
                self.assertEqual(1, code)
                self.assertFalse(report.exists())
                self.assertNotIn(CANARY, output + error)


if __name__ == '__main__':
    unittest.main()
