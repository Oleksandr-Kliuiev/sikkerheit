import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_m365_fields.py'
spec = importlib.util.spec_from_file_location('audit_saved_m365_fields', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedM365FieldsTests(unittest.TestCase):
    def test_missing_null_invalid_and_private_values_are_distinct(self):
        rules, rows = [], []
        for number in range(1, 7):
            check = f'M365-{number:03}'
            definition = {'type': 'object', 'properties': {'field': {'type': ['integer', 'null']}},
                          'required': ['field'], 'additionalProperties': False}
            rules.append({'if': {'properties': {'checkId': {'const': check}}},
                          'then': {'properties': {'evidence': definition}}})
            rows.append({'checkId': check, 'evidence': {'field': None if number == 1 else 0}})
        rows[1]['evidence'] = {'field': 'PRIVATE-CANARY'}
        rows[2]['evidence'] = {}
        result = module.summarize({'rows': rows}, {'allOf': rules})
        self.assertEqual({'field': 1}, result['checks'][0]['nullRequiredCounts'])
        self.assertEqual(1, result['checks'][1]['invalidEvidenceRows'])
        self.assertEqual({'field': 1}, result['checks'][2]['missingRequiredCounts'])
        self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
        rows.pop()
        with self.assertRaises(ValueError): module.summarize({'rows': rows}, {'allOf': rules})


if __name__ == '__main__': unittest.main()
