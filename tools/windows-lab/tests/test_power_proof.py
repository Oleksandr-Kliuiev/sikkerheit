import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('power_proof', Path(__file__).resolve().parents[1] / 'windows_power_proof.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PowerProofTests(unittest.TestCase):
    def setUp(self):
        self.a = {'boot': '2026-10-23T10:00:00Z', 'state': {'serviceStarts': '1'}, 'installationId': 'owned', 'dpapiSha256': 'cipher'}
        self.b = {**copy.deepcopy(self.a), 'boot': '2026-10-24T10:00:00Z', 'state': {'serviceStarts': '2'},
                  'serviceState': 'Running', 'serviceAccount': 'LocalSystem', 'dpapiDecrypts': True}
        self.m = {'keyThumbprint': 'key', 'keyProtection': 'software', 'cngSigns': True, 'lastAssignedSequence': 2,
                  'batches': [{'ScanId': 'a', 'Sequence': 1, 'sha256': 'body-a'}, {'ScanId': 'b', 'Sequence': 2, 'sha256': 'body-b'}]}
        self.remote = {'sshConnected': True, 'tailscaleOnline': True}

    def test_complete_independent_proof(self):
        self.assertTrue(module.verify(self.a, self.b, self.m, self.m, self.remote)['passed'])

    def test_system_green_with_unreachable_ssh_is_rejected(self):
        with self.assertRaises(ValueError):
            module.verify(self.a, self.b, self.m, self.m, {'sshConnected': False, 'tailscaleOnline': False})

    def test_same_boot_or_failed_decryption_is_rejected(self):
        for key, value in [('boot', self.a['boot']), ('dpapiDecrypts', False)]:
            b = copy.deepcopy(self.b); b[key] = value
            with self.assertRaises(ValueError):
                module.verify(self.a, b, self.m, self.m, self.remote)

    def test_key_or_queue_mutation_is_rejected(self):
        for key, value in [('keyThumbprint', 'new'), ('batches', list(reversed(self.m['batches'])))]:
            m = copy.deepcopy(self.m); m[key] = value
            with self.assertRaises(ValueError):
                module.verify(self.a, self.b, self.m, m, self.remote)


if __name__ == '__main__':
    unittest.main()
