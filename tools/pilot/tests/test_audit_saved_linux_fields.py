import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_linux_fields.py'
spec = importlib.util.spec_from_file_location('audit_saved_linux_fields', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedLinuxFieldsTests(unittest.TestCase):
    def test_selects_latest_batch_and_does_not_emit_values(self):
        rules, rows = [], []
        for i in range(1, 13):
            check = f'LIN-{i:03}'
            definition = {'type': 'object', 'properties': {'field': {'type': ['integer', 'null']}},
                          'required': ['field'], 'additionalProperties': False}
            rules.append({'if': {'properties': {'checkId': {'const': check}}},
                          'then': {'properties': {'evidence': definition}}})
            rows.append({'scanBatchId': 'new', 'checkId': check, 'collectionStatus': 'collected',
                         'evidence': {'field': None if i == 1 else 0}})
        rows[1]['evidence'] = {'field': 'PRIVATE-CANARY'}
        snapshot = {'batches': [{'id': 'old', 'receivedAt': '2026-10-24T12:00:00Z'},
                                {'id': 'new', 'receivedAt': '2026-10-25T13:00:00+01:00', 'sequence': 2, 'policyVersion': 2}],
                    'observations': rows,
                    'policies': [{'version': 2, 'configuration': {'activeCheckIds': [r['checkId'] for r in rows],
                                 'checks': {r['checkId']: {'assessmentMode': 'informational'} for r in rows}}}],
                    'assessments': [{'checkId': r['checkId'], 'assessmentMode': 'informational', 'result': None}
                                    for r in rows]}
        result = module.summarize(snapshot, {'allOf': rules})
        self.assertEqual(2, result['sequence'])
        self.assertTrue(result['checks'][0]['listedActive'])
        self.assertTrue(result['checks'][0]['allSavedInformationalWithoutResult'])
        self.assertEqual(['field'], result['checks'][0]['nullRequiredKeys'])
        self.assertGreater(result['checks'][1]['schemaErrorCount'], 0)
        self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
        snapshot['batches'].append(dict(snapshot['batches'][1]))
        with self.assertRaises(ValueError): module.summarize(snapshot, {'allOf': rules})


if __name__ == '__main__': unittest.main()
