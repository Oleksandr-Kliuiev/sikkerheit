import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from catalog import InvalidReference
from normalize import normalize


class ReferenceNormalizationTests(unittest.TestCase):
    def setUp(self):
        self.catalog = {'toolVersion': '0.9.4', 'profileId': 'win10', 'builds': [19045], 'entries': [
            {'id': '1', 'kind': 'integer', 'checkId': 'WIN-018', 'field': 'inactivitySeconds', 'argument': None},
            {'id': '2', 'kind': 'none', 'checkId': None, 'field': None, 'argument': None},
            {'id': '3', 'kind': 'audit_flags', 'checkId': 'WIN-019', 'field': 'subcategories', 'argument': 'public-guid'},
        ]}
        self.value = {'schemaVersion': 'sikkerheit-hardening-reference-input-v1', 'toolVersion': '0.9.4',
            'profileId': 'win10', 'build': 19045, 'rows': [
                {'id': '1', 'defaultUsed': False, 'sourceResult': 'Failed', 'value': 0},
                {'id': '2', 'defaultUsed': False, 'sourceResult': 'Passed', 'value': None},
                {'id': '3', 'defaultUsed': False, 'sourceResult': 'Failed', 'value': 'Failure'}]}

    def result(self): return normalize(json.dumps(self.value).encode(), self.catalog)

    def test_measured_failure_is_a_fact_without_applying_scanner_assessment(self):
        result = self.result()
        self.assertTrue(result['complete']); self.assertFalse(result['assessmentApplied'])
        self.assertEqual(0, result['rows'][0]['fact'])
        self.assertEqual({'id': 'public-guid', 'success': False, 'failure': True}, result['rows'][2]['fact'])

    def test_passing_default_never_becomes_an_observed_setting(self):
        self.value['rows'][0].update(defaultUsed=True, sourceResult='Passed', value=900)
        result = self.result(); self.assertFalse(result['complete'])
        self.assertEqual('defaulted', result['rows'][0]['status']); self.assertIsNone(result['rows'][0]['fact'])

    def test_missing_default_marker_is_unverified_even_when_source_says_passed(self):
        self.value['rows'][0].update(defaultUsed=None, sourceResult='Passed', value=900)
        self.assertEqual('unverified', self.result()['rows'][0]['status'])

    def test_missing_rows_remain_in_expected_coverage(self):
        self.value['rows'] = self.value['rows'][:1]
        result = self.result(); self.assertEqual(3, result['expected']); self.assertEqual(2, result['coverage']['not_executed'])
        self.assertFalse(result['complete'])

    def test_wrong_os_profile_version_and_empty_output_are_rejected(self):
        for key, bad in [('build', 26100), ('build', True), ('profileId', 'other'), ('toolVersion', 'latest'), ('rows', [])]:
            with self.subTest(key=key):
                original = self.value[key]; self.value[key] = bad
                with self.assertRaises(InvalidReference): self.result()
                self.value[key] = original

    def test_unknown_fields_ids_duplicates_and_false_boolean_numbers_are_rejected(self):
        for change in ('field', 'id', 'duplicate', 'boolean', 'negative', 'string'):
            original = json.loads(json.dumps(self.value))
            if change == 'field': self.value['rows'][0]['path'] = 'private'
            if change == 'id': self.value['rows'][0]['id'] = 'outside'
            if change == 'duplicate': self.value['rows'][1] = self.value['rows'][0]
            if change in ('boolean', 'negative', 'string'):
                self.value['rows'][0]['value'] = {'boolean': True, 'negative': -1, 'string': '900'}[change]
            with self.subTest(change=change), self.assertRaises(InvalidReference): self.result()
            self.value = original

    def test_unmapped_raw_values_are_never_forwarded(self):
        self.value['rows'][1]['value'] = 'private-account-or-registry-data'
        with self.assertRaisesRegex(InvalidReference, 'unexpected_raw_reference_value'): self.result()

    def test_truncated_duplicate_properties_and_oversized_output_are_rejected(self):
        for raw in (b'{', b'{"rows":[],"rows":[]}', b' ' * 262145):
            with self.subTest(raw=raw[:20]), self.assertRaises(InvalidReference): normalize(raw, self.catalog)

    def test_unknown_audit_string_is_not_a_negative_or_success(self):
        self.value['rows'][2]['value'] = 'unrecognized-locale'
        with self.assertRaisesRegex(InvalidReference, 'unknown_reference_audit_value'): self.result()

    def test_unreadable_mapped_value_is_unverified_without_losing_another_measured_fail(self):
        self.value['rows'][0]['value'] = None
        result = self.result(); self.assertEqual('unverified', result['rows'][0]['status'])
        self.assertEqual('measured', result['rows'][2]['status']); self.assertFalse(result['complete'])

    def test_asr_unmarked_zero_fallback_never_proves_a_measured_disabled_rule(self):
        self.catalog['entries'][0].update(kind='asr_action', checkId='WIN-017', field='asrRules', argument='asr-guid')
        self.value['rows'][0].update(defaultUsed=False, sourceResult='Failed', value=0)
        row = self.result()['rows'][0]; self.assertEqual('unverified', row['status']); self.assertIsNone(row['fact'])
        self.value['rows'][0]['value'] = 1
        row = self.result()['rows'][0]; self.assertEqual('measured', row['status'])
        self.assertEqual({'id': 'asr-guid', 'action': 'block'}, row['fact'])


if __name__ == '__main__': unittest.main()
