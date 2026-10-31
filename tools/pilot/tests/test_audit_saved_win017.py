import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_win017.py'
spec = importlib.util.spec_from_file_location('audit_saved_win017', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedWin017Tests(unittest.TestCase):
    def test_null_is_unknown_and_private_evidence_is_not_emitted(self):
        evidence = {'exclusionCount': None, 'asrRules': ['PRIVATE-CANARY']}
        row = {'checkId': 'WIN-017', 'source': 'agent', 'collectionStatus': 'collected',
               'observedAt': '2026-10-27T19:00:00Z', 'evidence': evidence}
        snapshot = {'capturedAt': '2026-10-27T23:00:00Z', 'devices': [
            {'name': 'OPTIPLEX7040', 'batch': {'observations': [row]}}]}
        source = {'read': 'success', **{key: {'isNull': True} for key in module.LISTS}}
        probe = {'defenderWmi': source, 'defenderCmdlet': {**source,
                 'HideExclusionsFromLocalUsers': {'value': True}}}
        result = module.summarize(snapshot, probe)
        self.assertTrue(result['fields']['exclusionCount']['isNull'])
        self.assertEqual(4, result['laterProbeSources']['defenderWmi']['nullLists'])
        self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
        snapshot['devices'].append(snapshot['devices'][0])
        with self.assertRaises(ValueError): module.summarize(snapshot, probe)


if __name__ == '__main__':
    unittest.main()
