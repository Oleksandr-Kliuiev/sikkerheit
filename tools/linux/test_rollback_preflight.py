import errno
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('rollback_preflight', Path(__file__).with_name('rollback_preflight.py'))
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


class RollbackPreflightTests(unittest.TestCase):
    def test_dangling_destination_and_foreign_diversion_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / 'appsettings.json'
            config.write_text('synthetic')
            destination = Path(str(config) + '.distrib')
            destination.symlink_to('missing')
            with patch.object(preflight, 'check_path', return_value='checked'), \
                 patch.object(preflight.os, 'geteuid', return_value=0), \
                 patch.object(preflight.subprocess, 'run') as run:
                run.return_value.returncode = 0
                run.return_value.stdout = str(config) + '.foreign\n'
                result = preflight.inspect(config, destination)
            self.assertIn('destination_exists', result['observedConflicts'])
            self.assertIn('existing_or_unverifiable_diversion', result['observedConflicts'])
            self.assertFalse(result['rollbackAuthorized'])
            self.assertNotIn('synthetic', str(result))

    def test_acl_query_failure_does_not_claim_safe(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'config'
            path.write_text('synthetic')
            info = path.lstat()
            fake = type('Stat', (), {'st_mode': info.st_mode & ~0o022, 'st_uid': 0, 'st_nlink': 1})()
            with patch.object(Path, 'lstat', return_value=fake), \
                 patch.object(os, 'getxattr', side_effect=OSError(errno.ENOTSUP, 'unsupported'), create=True):
                self.assertEqual(preflight.check_path(path, False), 'acl_unverifiable')

    def test_diversion_query_failure_is_not_clear(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / 'config'
            with patch.object(preflight, 'check_path', return_value='checked'), \
                 patch.object(preflight.os, 'geteuid', return_value=0), \
                 patch.object(preflight.subprocess, 'run', side_effect=FileNotFoundError):
                result = preflight.inspect(config, Path(temp) / 'absent')
            self.assertIn('existing_or_unverifiable_diversion', result['observedConflicts'])
            self.assertFalse(result['rollbackAuthorized'])

    def test_hardlinked_config_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'config'
            path.write_text('synthetic')
            os.link(path, Path(temp) / 'other')
            info = path.lstat()
            fake = type('Stat', (), {'st_mode': info.st_mode & ~0o022, 'st_uid': 0, 'st_nlink': info.st_nlink})()
            with patch.object(Path, 'lstat', return_value=fake):
                self.assertEqual(preflight.check_path(path, False), 'multiple_links')

    def test_database_detects_destination_reserved_by_another_diversion(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / 'diversions'
            config = Path('/opt/sikkerheit/agent/appsettings.json')
            destination = Path(str(config) + '.distrib')
            database.write_text('/other/source\n' + str(destination) + '\n:\n')
            actual_fstat = os.fstat
            def root_fstat(fd):
                info = actual_fstat(fd)
                return type('Stat', (), {'st_mode': info.st_mode & ~0o022, 'st_uid': 0, 'st_nlink': 1})()
            with patch.object(preflight, 'check_path', return_value='checked'), \
                 patch.object(preflight.os, 'fstat', side_effect=root_fstat):
                self.assertEqual(preflight.inspect_diversion_database(config, destination, database), 'diversion_path_conflict')

    def test_malformed_diversion_database_is_unverifiable(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / 'diversions'
            database.write_text('/incomplete\n')
            actual_fstat = os.fstat
            def root_fstat(fd):
                info = actual_fstat(fd)
                return type('Stat', (), {'st_mode': info.st_mode & ~0o022, 'st_uid': 0, 'st_nlink': 1})()
            with patch.object(preflight, 'check_path', return_value='checked'), \
                 patch.object(preflight.os, 'fstat', side_effect=root_fstat):
                self.assertEqual(preflight.inspect_diversion_database(Path('/a'), Path('/b'), database), 'diversion_database_unverifiable')


if __name__ == '__main__':
    unittest.main()
