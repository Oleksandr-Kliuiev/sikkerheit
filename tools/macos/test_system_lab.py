import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('system_lab', Path(__file__).with_name('system_lab.py'))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class LifecycleIntegrityTests(unittest.TestCase):
    def test_modified_or_wrong_architecture_candidate_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / 'candidate.pkg'
            package.write_bytes(b'synthetic-package')
            metadata = {'runtime': 'osx-arm64', 'sha256': hashlib.sha256(package.read_bytes()).hexdigest()}
            sidecar = package.with_suffix('.pkg.json')
            sidecar.write_text(json.dumps(metadata))
            self.assertEqual(lab.verified_package(package), package.resolve())
            package.write_bytes(b'modified')
            with self.assertRaises(RuntimeError):
                lab.verified_package(package)
            metadata.update(runtime='osx-x64', sha256=hashlib.sha256(package.read_bytes()).hexdigest())
            sidecar.write_text(json.dumps(metadata))
            with self.assertRaises(RuntimeError):
                lab.verified_package(package)

    def test_operator_config_is_verified_separately_from_package_payload(self):
        expected = {'agent.dll': 'agent-hash', 'appsettings.json': 'old-default'}
        updated = {'agent.dll': 'agent-hash', 'appsettings.json': 'operator-hash'}
        lab.assert_payload_matches(updated, expected, 'operator-hash')
        with self.assertRaises(RuntimeError):
            lab.assert_payload_matches({'agent.dll': 'agent-hash', 'appsettings.json': 'old-default'}, expected, 'operator-hash')
        with self.assertRaises(RuntimeError):
            lab.assert_payload_matches({'agent.dll': 'agent-hash'}, expected, 'operator-hash')
        with self.assertRaises(RuntimeError):
            lab.assert_payload_matches({'agent.dll': 'changed', 'appsettings.json': 'operator-hash'}, expected, 'operator-hash')
        with self.assertRaises(RuntimeError):
            lab.assert_payload_matches({'agent.dll': 'agent-hash', 'appsettings.json': 'operator-hash', 'other': 'extra'}, expected, 'operator-hash')

    def test_payload_comparison_detects_added_removed_and_modified_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'agent.dll'
            binary.write_bytes(b'original')
            original = lab.payload_hashes(root)
            binary.write_bytes(b'changed')
            self.assertNotEqual(lab.payload_hashes(root), original)
            binary.write_bytes(b'original')
            extra = root / 'extra'
            extra.write_bytes(b'extra')
            self.assertNotEqual(lab.payload_hashes(root), original)
            extra.unlink()
            self.assertEqual(lab.payload_hashes(root), original)
            binary.unlink()
            self.assertNotEqual(lab.payload_hashes(root), original)


if __name__ == '__main__':
    unittest.main()
