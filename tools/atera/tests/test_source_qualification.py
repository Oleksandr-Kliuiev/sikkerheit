"""Source semantics/identity/time tests. Synthetic inputs only; no service, API or credentials."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inventory_bridge import PlanningError
from source_history import history, validate_history
from source_qualification import qualify

NOW = datetime(2026, 10, 28, 0, 0, tzinfo=timezone.utc)
AT = NOW.isoformat()


def guid(n): return str(UUID(int=n))


def patch(items, at=AT): return {'sourceAt': at, 'items': items}


def installation(version='170', at=AT, name='XProtectPayloads'):
    return {'name': f'{name} ({version})', 'installDate': at}


def fixture():
    org, review = guid(100), guid(200)
    scope = {'schemaVersion': 'source-qualification-scope-v1', 'reviewId': review, 'devices': []}
    atera = {'capturedAt': AT, 'reviewId': review, 'devices': []}
    active = ['WIN-001', 'WIN-007', 'WIN-011', 'WIN-015', 'WIN-016', 'MAC-001', 'MAC-008', 'MAC-010']
    native = {'capturedAt': AT, 'organizationId': org,
              'policy': {'version': 1, 'configuration': {'activeCheckIds': active}}, 'devices': []}
    for n, platform in enumerate(['windows', 'macos', 'macos']):
        binding = {'organizationId': org, 'deviceId': guid(300 + n), 'deviceGuid': guid(400 + n),
                   'agentId': n + 1, 'customerId': 20, 'platform': platform}
        scope['devices'].append(binding)
        data = {k: v for k, v in binding.items() if k != 'platform'}
        data.update(detail={'AgentID': n + 1, 'CustomerID': 20, 'DeviceGuid': guid(400 + n),
            'OS': 'Windows 10 Pro x64' if n == 0 else 'macOS Tahoe x64',
            'OSVersion': '22H2' if n == 0 else '26.6.2', 'OSBuild': '19045.6466' if n == 0 else '25G83',
            'SystemDrive': 'C' if n == 0 else None, 'LastSeen': AT, 'LastRebootTime': AT},
            detailSourceAt=None, detailFetchedAt=AT,
            hardwareDisks=[{'values': {'Drive': 'C:' if n == 0 else '/', 'Total': 100000 if n == 0 else 245107}}],
            patches={'installed-patches': patch([installation(), installation('5368', name='XProtectPlistConfigData')])})
        atera['devices'].append(data)
        evidence = {'WIN-001': {'totalBytes': 100000 * 1048576 + 1234, 'freeBytes': 5000000000},
                    'WIN-007': {'rebootRequired': False, 'lastBootAt': AT},
                    'WIN-011': {'editionId': 'Professional', 'build': 19045, 'ubr': 6466, 'architecture': 'x64', 'displayVersion': '22H2'},
                    'WIN-015': {'complete': True, 'scope': 'machine_and_loaded_users', 'productsCount': 33},
                    'WIN-016': {'inventoryCheckId': 'WIN-015'}} if n == 0 else {
                    'MAC-001': {'totalBytes': 245107195904, 'freeBytes': 22000000000},
                    'MAC-008': {'productVersion': '26.6.2', 'buildVersion': '25G83', 'architecture': 'arm64'},
                    'MAC-010': {'configurationVersion': None, 'payloadVersion': None, 'automaticSecurityUpdatesEnabled': True}}
        native['devices'].append({'deviceId': binding['deviceId'], 'platform': platform, 'status': 'active', 'identityState': 'ok',
            'projectionSequence': 8, 'batch': {'sequence': 8, 'completedAt': AT, 'isFull': True, 'clockInconsistent': False,
            'payloadHash': 'a' * 64, 'policyVersion': 1, 'observations': [{'checkId': k, 'evidence': v, 'evidenceFields': list(v),
            'source': 'agent', 'collectionStatus': 'collected', 'observedAt': AT} for k, v in evidence.items()]}})
    return scope, atera, native


class SourceQualificationTests(unittest.TestCase):
    def run_qualification(self, inputs=None, **kwargs): return qualify(*(inputs or fixture()), NOW, **kwargs)

    def test_matching_os_values_do_not_override_wrong_mac_architecture_or_unknown_source_time(self):
        result = self.run_qualification()
        self.assertTrue(result['comparisonComplete'])
        self.assertEqual(result['summary']['architectureConflicts'], 2)
        self.assertEqual(result['summary']['collectorReplacementsApproved'], 0)
        self.assertFalse(result['changesApplied'])
        self.assertIsNone(result['assessmentResult'])
        for device in result['devices']:
            for row in device['checks']:
                self.assertFalse(row['replacementEligible'])
                self.assertEqual(row['ateraInventoryQuality'], 'unknown_source_time')
        mac = next(r for r in result['devices'][1]['checks'] if r['checkId'] == 'MAC-008')
        self.assertTrue(mac['diagnostics']['build_version']['valuesMatch'])
        self.assertTrue(mac['diagnostics']['architecture_label']['conflict'])

    def test_last_seen_modified_and_fetch_time_do_not_become_inventory_observation_time(self):
        inputs = fixture()
        for row in inputs[1]['devices']:
            row['detail'].update(LastSeen=AT, Modified=AT)
            row['detailFetchedAt'] = AT
        self.assertTrue(all(r['ateraInventoryQuality'] == 'unknown_source_time'
                            for d in self.run_qualification(inputs)['devices'] for r in d['checks']))

    def test_customer_guid_organization_and_device_substitution_are_rejected_before_qualification(self):
        for field, value in [('customerId', 999), ('deviceGuid', guid(900)), ('organizationId', guid(901)), ('deviceId', guid(902))]:
            inputs = fixture(); inputs[1]['devices'][0][field] = value
            with self.subTest(field=field), self.assertRaises(PlanningError): self.run_qualification(inputs)
        inputs = fixture(); inputs[1]['devices'][0]['detail']['CustomerID'] = 999
        with self.assertRaisesRegex(PlanningError, 'detail_identity_mismatch'): self.run_qualification(inputs)

    def test_boolean_ids_and_duplicate_active_checks_are_not_normalized_into_valid_input(self):
        inputs = fixture(); inputs[1]['devices'][0]['agentId'] = True
        with self.assertRaisesRegex(PlanningError, 'external_identity_mismatch'): self.run_qualification(inputs)
        inputs = fixture(); inputs[2]['policy']['configuration']['activeCheckIds'].append('WIN-001')
        with self.assertRaisesRegex(PlanningError, 'duplicate_active_check'): self.run_qualification(inputs)

    def test_unknown_active_collector_is_retained_but_not_claimed_as_qualified(self):
        inputs = fixture(); inputs[2]['policy']['configuration']['activeCheckIds'].append('WIN-099')
        result = self.run_qualification(inputs)
        self.assertFalse(result['comparisonComplete'])
        row = next(r for r in result['devices'][0]['checks'] if r['checkId'] == 'WIN-099')
        self.assertEqual(row['collectorAction'], 'retain')
        self.assertEqual(row['area'], 'unqualified_check')

    def test_duplicate_and_unreviewed_devices_are_rejected(self):
        inputs = fixture(); inputs[1]['devices'].append(deepcopy(inputs[1]['devices'][0]))
        with self.assertRaisesRegex(PlanningError, 'duplicate_atera_agent'): self.run_qualification(inputs)
        inputs = fixture(); inputs[1]['devices'].append({**inputs[1]['devices'][0], 'agentId': 999})
        with self.assertRaisesRegex(PlanningError, 'unscoped_atera_device'): self.run_qualification(inputs)

    def test_missing_device_or_observation_is_incomplete_instead_of_a_zero_or_a_pass(self):
        inputs = fixture(); inputs[1]['devices'].pop()
        result = self.run_qualification(inputs)
        self.assertFalse(result['comparisonComplete'])
        self.assertEqual(result['devices'][-1]['status'], 'missing_source')
        inputs = fixture(); inputs[2]['devices'][0]['batch']['observations'].pop()
        result = self.run_qualification(inputs)
        self.assertFalse(result['comparisonComplete'])
        missing = next(r for r in result['devices'][0]['checks'] if r['checkId'] == 'WIN-016')
        self.assertEqual(missing['nativeQuality'], 'unavailable_or_unqualified_fact')
        self.assertNotEqual(missing['decision'], 'keep_already_reuses_inventory')

    def test_stale_capture_wrong_policy_clock_and_projection_are_not_qualified(self):
        for kind in ['stale', 'policy', 'clock', 'hash']:
            inputs = fixture()
            if kind == 'stale': inputs[1]['capturedAt'] = (NOW - timedelta(hours=25)).isoformat()
            elif kind == 'policy': inputs[2]['devices'][0]['batch']['policyVersion'] = 2
            elif kind == 'clock': inputs[2]['devices'][0]['batch']['clockInconsistent'] = True
            else: inputs[2]['devices'][0]['batch']['payloadHash'] = None
            with self.subTest(kind=kind): self.assertFalse(self.run_qualification(inputs)['comparisonComplete'])
        inputs = fixture(); inputs[2]['devices'][0]['batch']['sequence'] = 99
        with self.assertRaisesRegex(PlanningError, 'wrong_projection_sequence'): self.run_qualification(inputs)

    def test_disk_units_are_only_hypotheses_and_no_conversion_is_applied_to_free_space(self):
        devices = self.run_qualification()['devices']
        disk = lambda d: next(r['diagnostics'] for r in d['checks'] if r['area'].endswith('volume_space'))
        self.assertEqual(disk(devices[0])['totalSizeCompatibleWith'], ['binary_MiB'])
        self.assertEqual(disk(devices[1])['totalSizeCompatibleWith'], ['decimal_MB'])
        self.assertFalse(disk(devices[0])['unitDeclaredByApi'])
        self.assertFalse(disk(devices[1])['freeSpaceEquivalenceConfirmed'])
        inputs = fixture(); inputs[1]['devices'][0]['detail']['SystemDrive'] = None
        result = self.run_qualification(inputs)
        self.assertEqual(disk(result['devices'][0])['status'], 'unknown_volume_scope')

    def test_software_reference_is_not_counted_as_a_second_inventory_collection(self):
        result = self.run_qualification()
        row = next(r for r in result['devices'][0]['checks'] if r['checkId'] == 'WIN-016')
        self.assertEqual(row['decision'], 'keep_already_reuses_inventory')

    def test_platform_or_nonunique_registration_cannot_be_qualified(self):
        inputs = fixture(); inputs[1]['devices'][0]['detail']['OS'] = 'macOS'
        with self.assertRaisesRegex(PlanningError, 'platform_mismatch'): self.run_qualification(inputs)
        inputs = fixture(); inputs[2]['devices'][0]['identityState'] = 'conflict'
        with self.assertRaisesRegex(PlanningError, 'native_registration_not_active_unique'): self.run_qualification(inputs)


class InstallationHistoryTests(unittest.TestCase):
    def test_missing_and_empty_arrays_are_different_and_neither_proves_absent_protection(self):
        unknown, empty = history(patch(None), NOW), history(patch([]), NOW)
        self.assertEqual(unknown['families']['XProtectPayloads']['status'], 'unavailable')
        self.assertEqual(empty['families']['XProtectPayloads']['status'], 'no_reported_history')
        self.assertFalse(empty['currentProtectionConfirmed'])
        self.assertFalse(empty['assessmentEligible'])

    def test_latest_install_is_by_time_even_after_a_downgrade_and_not_by_version_or_array_order(self):
        rows = [installation('170', (NOW - timedelta(days=2)).isoformat()), installation('163', AT)]
        latest = history(patch(rows), NOW)['families']['XProtectPayloads']['latestReportedInstall']
        self.assertEqual(latest, {'version': '163', 'installedAt': AT})

    def test_ambiguous_dates_invalid_time_and_unknown_family_format_do_not_choose_a_version(self):
        for records in [[installation('170'), installation('163')],
                        [installation(at='2026-10-28T00:00:00')],
                        [{'name': 'XProtectPayloads unknown', 'installDate': AT}],
                        [installation(at=(NOW + timedelta(hours=2)).isoformat())]]:
            row = history(patch(records), NOW)['families']['XProtectPayloads']
            with self.subTest(records=records):
                self.assertEqual(row['status'], 'ambiguous_or_invalid_history')
                self.assertIsNone(row['latestReportedInstall'])

    def test_cloudkit_is_not_misidentified_as_the_configuration_or_payload_family(self):
        result = history(patch([installation('5368', name='XProtectCloudKitUpdate')]), NOW)
        self.assertTrue(all(r['status'] == 'no_reported_history' for r in result['families'].values()))

    def test_retrieval_time_cannot_make_old_or_missing_patch_time_fresh(self):
        for at in [None, '2026-10-20T00:00:00Z', '2026-10-28T00:00:00', '2026-10-29T00:00:00Z']:
            result = history(patch([installation()], at), NOW)
            with self.subTest(at=at): self.assertNotEqual(result['quality'], 'fresh')

    def test_four_independent_history_matches_are_not_current_receipt_or_security_passes(self):
        inputs = fixture()
        independent = {'capturedAt': AT, 'meaning': 'installation_history_not_current_effective_state', 'events': [
            {'name': 'XProtectPayloads', 'version': '170', 'installedAt': AT},
            {'name': 'XProtectPlistConfigData', 'version': '5368', 'installedAt': AT}]}
        histories = {inputs[0]['devices'][i]['deviceId']: deepcopy(independent) for i in [1, 2]}
        result = qualify(*inputs, NOW, histories)
        self.assertEqual(result['summary']['independentlyMatchedHistoryEvents'], 4)
        self.assertEqual(result['summary']['collectorReplacementsApproved'], 0)
        for device in result['devices'][1:]:
            row = next(r for r in device['checks'] if r['checkId'] == 'MAC-010')
            self.assertEqual(row['diagnostics']['independentValidation']['status'], 'sample_verified')
            self.assertFalse(row['diagnostics']['reportedHistory']['assessmentEligible'])

    def test_an_independent_current_state_claim_or_foreign_device_is_rejected(self):
        with self.assertRaisesRegex(PlanningError, 'wrong_history_semantics'):
            validate_history(history(patch([]), NOW), {'meaning': 'current_protection'}, NOW)
        with self.assertRaisesRegex(PlanningError, 'unscoped_independent_history'):
            qualify(*fixture(), NOW, {guid(999): {}})


if __name__ == '__main__': unittest.main()
