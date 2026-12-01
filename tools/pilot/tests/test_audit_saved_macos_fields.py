import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_macos_fields.py'
spec = importlib.util.spec_from_file_location('audit_saved_macos_fields', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedMacFieldsTests(unittest.TestCase):
    def test_null_optional_fields_and_private_values_are_distinct(self):
        rules, rows = [], []
        for i in range(1, 11):
            check = f'MAC-{i:03}'
            definition = {'type': 'object', 'properties': {'field': {'type': ['integer', 'null']}},
                          'required': ['field'], 'additionalProperties': False}
            rules.append({'if': {'properties': {'checkId': {'const': check}}},
                          'then': {'properties': {'evidence': definition}}})
            rows.append({'checkId': check, 'collectionStatus': 'collected', 'evidence': {'field': None if i == 1 else 0}})
        rows[1]['evidence'] = {'field': 'PRIVATE-CANARY'}
        snapshot = {'capturedAt': 'time', 'devices': [
            {'name': name, 'platform': 'macos', 'batch': {'completedAt': 'time', 'policyVersion': 1, 'observations': rows}}
            for name in ('mini', 'private-laptop')]}
        result = module.summarize(snapshot, {'allOf': rules})
        self.assertEqual(['field'], result['devices'][0]['checks'][0]['nullRequiredKeys'])
        self.assertGreater(result['devices'][0]['checks'][1]['schemaErrorCount'], 0)
        self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
        self.assertNotIn('private-laptop', json.dumps(result))
        snapshot['devices'].append(snapshot['devices'][0])
        with self.assertRaises(ValueError): module.summarize(snapshot, {'allOf': rules})


if __name__ == '__main__': unittest.main()
