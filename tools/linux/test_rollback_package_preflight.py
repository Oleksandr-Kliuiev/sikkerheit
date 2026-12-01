import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('rollback_package_preflight', Path(__file__).with_name('rollback_package_preflight.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PackagePreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'package.deb'
        self.path.write_bytes(b'synthetic package')
        self.digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        actual_fstat = module.os.fstat
        def root_stat(fd):
            info = actual_fstat(fd)
            return type('Stat', (), {'st_mode': info.st_mode & ~0o022, 'st_uid': 0, 'st_nlink': info.st_nlink,
                'st_size': info.st_size, 'st_mtime_ns': info.st_mtime_ns, 'st_ctime_ns': info.st_ctime_ns})()
        self.fstat = patch.object(module.os, 'fstat', side_effect=root_stat)
        self.fstat.start()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.fstat.stop)

    def test_verified_identity_never_authorizes_rollback(self):
        outputs = [(0, 'Package: sikkerheit-agent\nVersion: 0.3.3\nArchitecture: amd64'),
                   (0, 'amd64'), (0, 'installed 0.3.11'), (0, '')]
        with patch.object(module, 'command', side_effect=outputs):
            result = module.inspect(self.path, self.digest)
        self.assertEqual([], result['observedConflicts'])
        self.assertFalse(result['rollbackAuthorized'])
        self.assertIn('digest_provenance', result['unverified'])

    def test_mismatch_stops_before_deb_parser(self):
        with patch.object(module, 'command') as run:
            result = module.inspect(self.path, '0' * 64)
        self.assertIn('sha256_mismatch', result['observedConflicts'])
        run.assert_not_called()

    def test_symlink_is_refused(self):
        link = self.path.with_name('link.deb')
        link.symlink_to(self.path)
        self.assertIn('package_unavailable_or_symlink', module.inspect(link, self.digest)['observedConflicts'])

    def test_unavailable_or_non_downgrade_is_not_accepted(self):
        outputs = [(0, 'Package: sikkerheit-agent\nVersion: 0.3.11\nArchitecture: amd64'),
                   (0, 'amd64'), (0, 'installed 0.3.11'), (1, '')]
        with patch.object(module, 'command', side_effect=outputs):
            result = module.inspect(self.path, self.digest)
        self.assertIn('not_verified_as_downgrade', result['observedConflicts'])

    def test_wrong_package_rejected_before_installed_check(self):
        with patch.object(module, 'command', return_value=(0, 'Package: foreign\nVersion: 1\nArchitecture: amd64')):
            result = module.inspect(self.path, self.digest)
        self.assertIn('wrong_package', result['observedConflicts'])

    def test_missing_parser_and_other_architecture_are_rejected(self):
        with patch.object(module, 'command', return_value=None):
            self.assertIn('package_metadata_unavailable', module.inspect(self.path, self.digest)['observedConflicts'])
        outputs = [(0, 'Package: sikkerheit-agent\nVersion: 0.3.3\nArchitecture: arm64'),
                   (0, 'amd64'), (0, 'installed 0.3.11'), (0, '')]
        with patch.object(module, 'command', side_effect=outputs):
            result = module.inspect(self.path, self.digest)
        self.assertIn('architecture_mismatch_or_unavailable', result['observedConflicts'])


if __name__ == '__main__':
    unittest.main()
