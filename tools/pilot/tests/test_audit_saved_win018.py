import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_win018.py'
spec = importlib.util.spec_from_file_location('audit_saved_win018', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedWin018Tests(unittest.TestCase):
    def test_absence_is_not_a_match_and_values_do_not_leak(self):
        probe = {'probe': {'evidence': {'scope': 'PRIVATE-CANARY', 'inactivitySeconds': 0}}}
        server = {'device': {'batch': {'sequence': 4, 'policyVersion': 1, 'isFull': True,
                    'win018': {'source': 'agent', 'collectionStatus': 'collected',
                               'evidence': {'scope': 'PRIVATE-CANARY', 'inactivitySeconds': None}}}}}
        result = module.compare(probe, server)
        self.assertTrue(result['fields']['scope']['matchesProbe'])
        self.assertFalse(result['fields']['inactivitySeconds']['matchesProbe'])
        self.assertFalse(result['fields']['uacEnabled']['matchesProbe'])
        self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
        server['device']['batch']['win018']['source'] = 'PRIVATE-CANARY'
        with self.assertRaises(ValueError):
            module.compare(probe, server)


if __name__ == '__main__':
    unittest.main()
