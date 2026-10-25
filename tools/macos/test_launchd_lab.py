"""Offline refusal/invariant tests for the owner-operated installed-agent laboratory."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('launchd_lab', Path(__file__).with_name('launchd_lab.py'))
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


class LaunchdLabTests(unittest.TestCase):
    def test_state_invariant_detects_body_identity_and_sequence_changes(self):
        before = {'installationSha256': 'identity', 'lastAssignedSequence': 2,
                  'batches': [{'scanId': 'scan', 'sequence': 2, 'bodySha256': 'body', 'bytes': 100}]}
        self.assertTrue(LAB.invariant(before, copy.deepcopy(before)))
        for key, value in [('installationSha256', 'other'), ('lastAssignedSequence', 3), ('batches', [])]:
            after = copy.deepcopy(before); after[key] = value
            self.assertFalse(LAB.invariant(before, after))
        after = copy.deepcopy(before); after['batches'][0]['bodySha256'] = 'modified'
        self.assertFalse(LAB.invariant(before, after))

    def test_bundle_refuses_mutated_sources_and_escaping_paths_before_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve() / 'work'; work.mkdir(); output = Path(folder).resolve() / 'verified'; output.mkdir()
            src = work / 'sample'; src.write_bytes(b'verified')
            sha = hashlib.sha256(src.read_bytes()).hexdigest()
            (work / 'bundle-manifest.json').write_text(json.dumps({'sample': sha}))
            LAB.copy_verified(work, output)
            self.assertEqual((output / 'sample').read_bytes(), b'verified')
            src.write_bytes(b'mutated')
            with self.assertRaises(ValueError): LAB.copy_verified(work, output)
            (work / 'bundle-manifest.json').write_text(json.dumps({'../escape': sha}))
            with self.assertRaises(ValueError): LAB.copy_verified(work, output)

    def test_synthetic_config_is_all_ten_checks_without_a_device_identity_or_credential(self):
        config = LAB.new_configuration()
        self.assertEqual(config['activeCheckIds'], ['MAC-%03d' % n for n in range(1, 11)])
        self.assertEqual(config['configSchemaVersion'], 2)
        self.assertEqual(config['scanJitterMinutes'], 0)
        self.assertNotIn('deviceId', config)
        self.assertNotIn('enrollmentKey', config)


if __name__ == '__main__':
    unittest.main()
