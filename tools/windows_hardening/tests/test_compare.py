from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from catalog import InvalidReference
from compare import compare, CHECKS


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.native = {'schemaVersion': 'sikkerheit-windows-native-reference-v1', 'processArchitecture': 'x64',
            'localSystem': True, 'collectorAssemblySha256': 'a'*64, 'identityBound': False, 'installedServiceChanged': False,
            'checks': [{'checkId': check, 'collectionStatus': 'collected', 'reasonCode': None,
                        'observedAt': '2026-10-30T07:00:00Z', 'evidence': {}} for check in sorted(CHECKS)]}
        self.reference = {'profileId': 'win10', 'rows': [
            {'id': '1', 'checkId': 'WIN-018', 'field': 'minimumPasswordLength', 'status': 'measured', 'fact': 0},
            {'id': '2', 'checkId': 'WIN-018', 'field': 'inactivitySeconds', 'status': 'defaulted', 'fact': None}]}
        self.check('WIN-018')['evidence'] = {'minimumPasswordLength': 0, 'inactivitySeconds': 0}

    def check(self, identity): return next(c for c in self.native['checks'] if c['checkId'] == identity)
    def result(self): return compare(self.reference, self.native)

    def test_defaults_are_excluded_and_a_measured_zero_matches_without_creating_a_pass(self):
        result = self.result(); self.assertEqual(1, result['comparedFields']); self.assertEqual(1, result['counts']['match'])
        self.assertFalse(result['assessmentApplied'])

    def test_real_difference_unknown_and_boolean_integer_are_distinct(self):
        for value, state in [(14, 'difference'), (None, 'native_unknown'), (False, 'native_unknown')]:
            self.check('WIN-018')['evidence']['minimumPasswordLength'] = value
            with self.subTest(value=value): self.assertEqual(state, self.result()['comparisons'][0]['state'])

    def test_audit_guid_requires_one_exact_native_record_with_correct_flags(self):
        expected = {'id': 'public-guid', 'success': True, 'failure': False}
        self.reference['rows'][0].update(checkId='WIN-019', field='subcategories', fact=expected)
        self.check('WIN-019')['evidence'] = {'subcategories': [expected.copy()]}
        self.assertEqual(1, self.result()['counts']['match'])
        self.check('WIN-019')['evidence']['subcategories'].append(expected.copy())
        self.assertEqual(1, self.result()['counts']['native_unknown'])

    def test_an_unavailable_native_check_is_not_a_measured_difference(self):
        self.check('WIN-018').update(collectionStatus='unavailable', reasonCode='permission_denied', evidence=None)
        self.assertEqual(1, self.result()['counts']['native_unknown'])

    def test_wrong_process_context_extra_fields_and_duplicate_native_ids_are_rejected(self):
        self.native['localSystem'] = False
        with self.assertRaises(InvalidReference): self.result()
        self.native['localSystem'] = True; self.native['secret'] = 'not accepted'
        with self.assertRaises(InvalidReference): self.result()
        del self.native['secret']; self.native['checks'][1] = self.native['checks'][0]
        with self.assertRaises(InvalidReference): self.result()


if __name__ == '__main__': unittest.main()
