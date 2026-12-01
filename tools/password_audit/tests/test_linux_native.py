"""Actual Linux kernel ACL and foreground-terminal checks, using synthetic files only."""
import json
import os
from pathlib import Path
import platform
import struct
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.linux_privacy import filesystem_kind, no_linux_acl
from password_audit.private_output import write_private_json
from password_audit.readers import AuditInputError, private_text
from test_session_terminal import ACCOUNT, SECRET, MESSAGES, steps, terminal_session


def acl(mask=0, directory=False):
    # Linux UAPI posix_acl_xattr v2, little-endian fields. Named permission can be masked off.
    undefined = 0xFFFFFFFF
    entries = [(1, 7 if directory else 6, undefined), (2, 4, os.getuid() + 1),
        (4, 0, undefined), (16, mask, undefined), (32, 0, undefined)]
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


@unittest.skipUnless(sys.platform == 'linux', 'Real Linux ACL/filesystem only')
class LinuxNativeAclTests(unittest.TestCase):
    def test_owner_only_file_with_no_acl_is_readable_and_records_actual_filesystem(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'synthetic.txt'
            source.write_text('SYNTHETIC-PRIVATE-CANARY')
            source.chmod(0o600)
            with source.open('rb') as stream:
                kind = no_linux_acl(stream.fileno())
            self.assertEqual('SYNTHETIC-PRIVATE-CANARY', private_text(source, 100))
            evidence = os.environ.get('SIKKERHEIT_SESSION_PROOF_ROOT')
            if evidence:
                root = Path(evidence)
                root.mkdir(parents=True, exist_ok=True)
                (root / 'linux-profile.json').write_text(json.dumps({'system': platform.system(), 'release': platform.release(),
                    'machine': platform.machine(), 'python': platform.python_version(), 'uid': os.getuid(), 'gid': os.getgid(),
                    'filesystem': kind, 'scope': 'synthetic_files_and_owned_pty_only'}, indent=2) + '\n')

    def test_real_named_user_acl_is_refused_even_when_mode_600_masks_it(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'synthetic.txt'
            source.write_text('SYNTHETIC-PRIVATE-CANARY')
            source.chmod(0o600)
            os.setxattr(source, 'system.posix_acl_access', acl())
            self.assertEqual(0o600, source.stat().st_mode & 0o777)
            with source.open('rb') as stream:
                with self.assertRaisesRegex(AuditInputError, '^extended_input_acl_not_allowed$'):
                    no_linux_acl(stream.fileno())
            with self.assertRaisesRegex(AuditInputError, '^extended_input_acl_not_allowed$'): private_text(source, 100)
            os.removexattr(source, 'system.posix_acl_access')
            self.assertEqual('SYNTHETIC-PRIVATE-CANARY', private_text(source, 100))

    def test_real_effective_read_acl_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'synthetic.txt'
            source.write_text('SYNTHETIC-PRIVATE-CANARY')
            source.chmod(0o600)
            os.setxattr(source, 'system.posix_acl_access', acl(mask=4))
            self.assertEqual(0o640, source.stat().st_mode & 0o777)
            with source.open('rb') as stream:
                with self.assertRaisesRegex(AuditInputError, 'extended_input_acl_not_allowed'): no_linux_acl(stream.fileno())
            with self.assertRaisesRegex(AuditInputError, 'private_owner_only_file_required'): private_text(source, 100)

    def test_default_acl_inherits_into_mode_600_and_blocks_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            os.setxattr(root, 'system.posix_acl_default', acl(directory=True))
            control = root / 'control.txt'
            descriptor = os.open(control, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
            os.close(descriptor)
            self.assertEqual(0o600, control.stat().st_mode & 0o777)
            self.assertTrue(os.getxattr(control, 'system.posix_acl_access'))
            target = root / 'result.json'
            with self.assertRaisesRegex(AuditInputError, 'extended_input_acl_not_allowed'):
                write_private_json(target, {'synthetic': True})
            self.assertFalse(target.exists())

    def test_other_filesystem_models_are_not_accepted_as_no_acl(self):
        with Path('/proc/self/status').open('rb') as stream:
            with self.assertRaisesRegex(AuditInputError, 'input_filesystem_not_qualified'):
                filesystem_kind(stream.fileno())


@unittest.skipUnless(sys.platform == 'linux', 'Actual filesystem support/refusal probe')
class LinuxFilesystemProbeTests(unittest.TestCase):
    def test_acl_query_support_is_required_and_unsupported_fs_never_becomes_success(self):
        import errno
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'synthetic.txt'
            source.write_text('SYNTHETIC-PRIVATE-CANARY')
            source.chmod(0o600)
            with source.open('rb') as stream:
                kind = filesystem_kind(stream.fileno())
                try:
                    os.getxattr(stream.fileno(), 'system.posix_acl_access')
                except OSError as error:
                    if error.errno == errno.ENODATA:
                        self.assertEqual(kind, no_linux_acl(stream.fileno()))
                        outcome = 'query_supported'
                    elif error.errno == errno.ENOTSUP:
                        with self.assertRaisesRegex(AuditInputError, 'input_acl_unverifiable'):
                            no_linux_acl(stream.fileno())
                        with self.assertRaisesRegex(AuditInputError, 'input_acl_unverifiable'): private_text(source, 100)
                        target = root / 'result.json'
                        with self.assertRaisesRegex(AuditInputError, 'input_acl_unverifiable'):
                            write_private_json(target, {'synthetic': True})
                        self.assertFalse(target.exists())
                        outcome = 'refused_acl_query_not_supported'
                    else:
                        raise
                else:
                    self.fail('Unexpected ACL on a newly created control')
            evidence = os.environ.get('SIKKERHEIT_SESSION_PROOF_ROOT')
            if evidence:
                folder = Path(evidence)
                folder.mkdir(parents=True, exist_ok=True)
                (folder / 'linux-probe.json').write_text(json.dumps({'filesystem': kind, 'aclInspection': outcome,
                    'system': platform.system(), 'release': platform.release(), 'machine': platform.machine(),
                    'python': platform.python_version(), 'uid': os.getuid(), 'gid': os.getgid()}, indent=2) + '\n')


@unittest.skipUnless(sys.platform == 'linux' and os.getuid() != 0, 'Ordinary Linux user with real PTY')
class LinuxNativeSessionTests(unittest.TestCase):
    def test_pty_without_controlling_session_is_refused_before_account_selection(self):
        status, transcript = terminal_session('en', [], attach_terminal=False)
        self.assertEqual(1, status)
        self.assertIn(MESSAGES['en']['error.linux_user_session_required'], transcript)
        self.assertNotIn(MESSAGES['en']['account'].format(number=1), transcript)

    def test_background_process_in_own_terminal_is_refused_before_account_selection(self):
        status, transcript = terminal_session('en', [], background=True)
        self.assertEqual(1, status)
        self.assertIn(MESSAGES['en']['error.linux_user_session_required'], transcript)
        self.assertNotIn(MESSAGES['en']['account'].format(number=1), transcript)

    def test_launcher_runs_as_same_user_and_produces_private_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = root / 'one.csv', root / 'two.csv'
            for source, service in ((first, 'app.example.test'), (second, 'mail.example.test')):
                source.write_text(f'url,username,password\nhttps://{service},{ACCOUNT},{SECRET}\n')
                source.chmod(0o600)
            result, scope = root / 'result.json', root / 'scope.json'
            status, transcript = terminal_session('en', steps('en', first, second, result, scope), via_launcher=True)
            self.assertEqual(0, status)
            self.assertEqual(2, json.loads(result.read_text())['summary']['reusedEntries'])
            for file in (result, scope):
                self.assertEqual(os.getuid(), file.stat().st_uid)
                self.assertEqual(0o600, file.stat().st_mode & 0o777)
            for canary in (str(root), ACCOUNT, SECRET): self.assertNotIn(canary, transcript)
            evidence = os.environ.get('SIKKERHEIT_SESSION_PROOF_ROOT')
            if evidence:
                folder = Path(evidence)
                folder.mkdir(parents=True, exist_ok=True)
                (folder / 'linux-launcher.txt').write_text(transcript)
                (folder / 'linux-launcher-result.json').write_text(result.read_text())


@unittest.skipUnless(sys.platform == 'linux' and os.getuid() == 0, 'Separate native root-refusal profile')
class LinuxRootNativeTests(unittest.TestCase):
    def test_root_with_real_controlling_pty_is_refused(self):
        status, transcript = terminal_session('en', [])
        self.assertEqual(1, status)
        self.assertIn(MESSAGES['en']['error.interactive_user_required'], transcript)
        self.assertNotIn(MESSAGES['en']['account'].format(number=1), transcript)


if __name__ == '__main__':
    unittest.main()
