import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_windows_fields.py'
spec = importlib.util.spec_from_file_location('audit_saved_windows_fields', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedWindowsFieldsTests(unittest.TestCase):
    def test_redaction_null_and_nested_schema_errors_are_distinct(self):
        rules, rows = [], []
        for i in range(1, 25):
            check = f'WIN-{i:03}'
            definition = {'type': 'object', 'properties': {'field': {'type': ['integer', 'null']}},
                          'required': ['field'], 'additionalProperties': False}
            rules.append({'if': {'properties': {'checkId': {'const': check}}},
                          'then': {'properties': {'evidence': definition}}})
            rows.append({'checkId': check, 'collectionStatus': 'collected', 'evidenceFields': ['field'],
                         'evidence': {'field': None if i == 1 else 0}})
        rows[1]['evidence'] = {'field': 'PRIVATE-CANARY'}
        rows[14]['evidence'] = {'productsCount': 1}
        snapshot = {'capturedAt': 'time', 'devices': [{'name': 'OPTIPLEX7040', 'batch': {
                    'completedAt': 'time', 'policyVersion': 1, 'observations': rows}}]}
        result = module.summarize(snapshot, {'allOf': rules})
        self.assertEqual(['field'], result['checks'][0]['nullRequiredKeys'])
        self.assertGreater(result['checks'][1]['schemaErrorCount'], 0)
        self.assertIsNone(result['checks'][14]['schemaErrorCount'])
        self.assertEqual([], result['checks'][14]['missingRequiredKeys'])
        self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
        rows.pop()
        with self.assertRaises(ValueError): module.summarize(snapshot, {'allOf': rules})


if __name__ == '__main__':
    unittest.main()
