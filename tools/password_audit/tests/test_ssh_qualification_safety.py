"""Safety gates for the owned SSH lab; these unit tests do not connect to a host."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.qualify_ssh import BOOTSTRAP, CLEANUP, ssh_prefix
from password_audit.ssh_probe import owned_stage, PREFIX

IDENTIFIER = '1' * 32


def payload(name, kind=tarfile.REGTYPE):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:gz') as archive:
        entry = tarfile.TarInfo(name)
        entry.type = kind
        if kind == tarfile.SYMTYPE:
            entry.linkname = '/etc/passwd'
        archive.addfile(entry, io.BytesIO())
    return output.getvalue()


class SshQualificationSafetyTests(unittest.TestCase):
    def test_only_saved_aliases_and_strict_existing_key_auth_are_used(self):
        command = ssh_prefix('hermes')
        for option in ('BatchMode=yes', 'StrictHostKeyChecking=yes', 'ClearAllForwardings=yes',
                'PasswordAuthentication=no', 'ControlPath=none', 'PermitLocalCommand=no', 'UpdateHostKeys=no', 'AddKeysToAgent=no'):
            self.assertIn(option, command)
        for host in ('-oProxyCommand=bad', 'user@host', 'ssh://host', 'host;echo bad', 'host\nother'):
            with self.assertRaises(ValueError): ssh_prefix(host)

    def test_stage_must_be_own_exact_private_directory_and_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            root = home / (PREFIX + IDENTIFIER)
            root.mkdir(mode=0o700)
            marker = root / 'owner.json'
            marker.write_text(json.dumps({'identifier': IDENTIFIER, 'uid': os.getuid()}))
            marker.chmod(0o600)
            with patch('pathlib.Path.home', return_value=home):
                self.assertEqual(root, owned_stage(root, IDENTIFIER))
                with self.assertRaises(ValueError): owned_stage(home, IDENTIFIER)
                marker.chmod(0o644)
                with self.assertRaises(ValueError): owned_stage(root, IDENTIFIER)
                marker.chmod(0o600)
                marker.write_text(json.dumps({'identifier': '2' * 32, 'uid': os.getuid()}))
                with self.assertRaises(ValueError): owned_stage(root, IDENTIFIER)

    def test_bootstrap_rejects_traversal_symlinks_and_foreign_paths(self):
        previous_umask = os.umask(0o077)
        self.addCleanup(os.umask, previous_umask)
        for name, kind in [('../outside.txt', tarfile.REGTYPE), ('/outside.txt', tarfile.REGTYPE),
            ('code/tools/password_audit/link.py', tarfile.SYMTYPE), ('foreign/file.py', tarfile.REGTYPE)]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                home = Path(directory)
                with patch('pathlib.Path.home', return_value=home), patch('platform.system', return_value='Linux'), \
                        patch('platform.machine', return_value='x86_64'), patch('os.getuid', return_value=1000), \
                        patch('os.getresuid', return_value=(1000,) * 3, create=True), \
                        patch('sys.argv', ['bootstrap', IDENTIFIER]), \
                        patch('sys.stdin', SimpleNamespace(buffer=io.BytesIO(payload(name, kind)))):
                    with self.assertRaises(SystemExit): exec(BOOTSTRAP, {})
                self.assertFalse((home / 'outside.txt').exists())

    def test_cleanup_refuses_symlink_and_foreign_marker_and_preserves_unrelated_files(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            unrelated = home / 'unrelated'
            unrelated.mkdir()
            canary = unrelated / 'canary.txt'
            canary.write_text('PRESERVE-SYNTHETIC-UNRELATED-FILE')
            root = home / (PREFIX + IDENTIFIER)
            root.symlink_to(unrelated, target_is_directory=True)
            with patch('pathlib.Path.home', return_value=home), patch('sys.argv', ['cleanup', IDENTIFIER]):
                with self.assertRaises(SystemExit): exec(CLEANUP, {})
                root.unlink()
                root.mkdir(mode=0o700)
                marker = root / 'owner.json'
                marker.write_text(json.dumps({'identifier': '2' * 32, 'uid': os.getuid()}))
                marker.chmod(0o600)
                with self.assertRaises(SystemExit): exec(CLEANUP, {})
            self.assertEqual('PRESERVE-SYNTHETIC-UNRELATED-FILE', canary.read_text())
            self.assertTrue(root.exists())

    def test_cleanup_removes_only_matching_owned_empty_stage(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            root = home / (PREFIX + IDENTIFIER)
            root.mkdir(mode=0o700)
            marker = root / 'owner.json'
            marker.write_text(json.dumps({'identifier': IDENTIFIER, 'uid': os.getuid()}))
            marker.chmod(0o600)
            with patch('pathlib.Path.home', return_value=home), patch('sys.argv', ['cleanup', IDENTIFIER]), redirect_stdout(io.StringIO()) as output:
                exec(CLEANUP, {})
            self.assertFalse(root.exists())
            self.assertTrue(json.loads(output.getvalue())['stageAbsent'])


if __name__ == '__main__':
    unittest.main()
