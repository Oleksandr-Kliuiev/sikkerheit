import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_adale_policy.py'
spec = importlib.util.spec_from_file_location('audit_saved_adale_policy', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedAdalePolicyTests(unittest.TestCase):
    def test_server_mode_is_not_treated_as_inactive_and_private_names_do_not_leak(self):
        checks = {f'{prefix}-{i:03}': {'assessmentMode': 'informational'}
                  for prefix, count in module.COUNTS.items() for i in range(1, count + 1)}
        config = {'activeCheckIds': ['M365-007', 'WIN-001', 'MAC-001'], 'checks': checks}
        def device(name, platform, check):
            return {'name': name, 'platform': platform, 'batch': {'policyVersion': 1, 'completedAt': 'time',
                    'observations': [{'checkId': check, 'collectionStatus': 'collected', 'evidence': 'PRIVATE-CANARY'}]}}
        snapshot = {'capturedAt': 'time', 'policy': {'version': 1, 'configuration': config}, 'devices': [
            device('OPTIPLEX7040', 'windows', 'WIN-001'), device('mini', 'macos', 'MAC-001'),
            device('PRIVATE-CANARY', 'macos', 'MAC-001')]}
        result = module.summarize(snapshot)
        modes = {entry['checkId']: entry for entry in result['modes']}
        self.assertTrue(modes['M365-007']['listedActive'])
        self.assertIsNone(modes['SYS-001']['listedActive'])
        self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
        snapshot['devices'].append(snapshot['devices'][0])
        with self.assertRaises(ValueError): module.summarize(snapshot)


if __name__ == '__main__': unittest.main()
