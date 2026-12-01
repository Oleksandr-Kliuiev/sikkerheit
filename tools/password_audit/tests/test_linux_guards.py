"""Negative models complement the actual Linux ACL/TTY tests; no real user data."""
import errno
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import MagicMock, mock_open, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.linux_privacy import LOCAL_FILESYSTEMS, filesystem_kind, no_linux_acl
from password_audit.linux_session import _process_status, require_linux_user_session
from password_audit.readers import AuditInputError

STATUS = 'Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n' + ''.join(
    key + ':\t0000000000000000\n' for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))


class LinuxAclModelTests(unittest.TestCase):
    def test_filesystem_is_taken_from_descriptor_and_unknown_models_are_closed(self):
        library = MagicMock()
        kind = [0xEF53]
        def statfs(descriptor, pointer):
            self.assertEqual(9, descriptor)
            pointer._obj.f_type = kind[0]
            return 0
        library.fstatfs.side_effect = statfs
        with patch('password_audit.linux_privacy.sys.platform', 'linux'), \
                patch('password_audit.linux_privacy.os.uname', return_value=SimpleNamespace(machine='aarch64')), \
                patch('password_audit.linux_privacy.ctypes.CDLL', return_value=library):
            for magic, expected in LOCAL_FILESYSTEMS.items():
                kind[0] = magic
                self.assertEqual(expected, filesystem_kind(9))
            for magic in (0x6969, 0xFF534D42, 0x65735546, 0x01021997, 123):
                kind[0] = magic
                with self.assertRaisesRegex(AuditInputError, '^input_filesystem_not_qualified$'): filesystem_kind(9)
            library.fstatfs.side_effect = None
            library.fstatfs.return_value = -1
            with self.assertRaisesRegex(AuditInputError, '^input_acl_unverifiable$'): filesystem_kind(9)

    def test_unknown_filesystem_never_passes_on_an_absent_posix_attribute(self):
        with patch('password_audit.linux_privacy.filesystem_kind', side_effect=AuditInputError('input_filesystem_not_qualified')), \
                patch('password_audit.linux_privacy.os.getxattr', create=True) as read:
            with self.assertRaisesRegex(AuditInputError, 'input_filesystem_not_qualified'): no_linux_acl(9)
            read.assert_not_called()

    def test_only_enodata_is_no_acl_even_empty_attributes_are_refused(self):
        with patch('password_audit.linux_privacy.filesystem_kind', return_value='tmpfs'), \
                patch('password_audit.linux_privacy.os.getxattr', create=True) as read:
            read.side_effect = OSError(errno.ENODATA, 'synthetic')
            self.assertEqual('tmpfs', no_linux_acl(9))
            for error in (errno.ENOTSUP, errno.EACCES, errno.EIO, errno.EBADF):
                read.side_effect = OSError(error, 'SYNTHETIC-PRIVATE-CANARY')
                with self.assertRaisesRegex(AuditInputError, '^input_acl_unverifiable$'): no_linux_acl(9)
            read.side_effect = None
            for value in (b'', b'synthetic ACL'):
                read.return_value = value
                with self.assertRaisesRegex(AuditInputError, 'extended_input_acl_not_allowed'): no_linux_acl(9)


class LinuxSessionModelTests(unittest.TestCase):
    def setUp(self):
        patches = {
            'os.getuid': 1000, 'os.getgid': 1000, 'os.getresuid': (1000,) * 3, 'os.getresgid': (1000,) * 3,
            'os.getsid': 42, 'os.getpgrp': 43, 'os.tcgetpgrp': 43, 'os.isatty': True,
            '_terminal_session': 42, '_process_status': ((1000,) * 4, (1000,) * 4, [0] * 4),
            'os.fstat': SimpleNamespace(st_mode=0o20620, st_uid=1000, st_dev=1, st_ino=9, st_rdev=136),
        }
        self.mocks = {}
        for name, value in patches.items():
            guard = patch('password_audit.linux_session.' + name, return_value=value, create=True)
            self.mocks[name] = guard.start()
            self.addCleanup(guard.stop)

    def test_regular_user_own_foreground_controlling_terminal(self):
        require_linux_user_session()
        self.assertEqual(3, self.mocks['_terminal_session'].call_count)

    def test_saved_or_filesystem_identity_and_capabilities_cannot_retain_privileges(self):
        for name, value in [('os.getresuid', (1000, 1000, 0)), ('os.getresgid', (1000, 1000, 0)),
            ('os.getgid', 0), ('_process_status', ((1000, 1000, 1000, 0), (1000,) * 4, [0] * 4)),
            ('_process_status', ((1000,) * 4, (1000,) * 4, [0, 0, 1, 0]))]:
            mock = self.mocks[name]
            before = mock.return_value
            mock.return_value = value
            with self.subTest(name=name), self.assertRaisesRegex(AuditInputError, 'interactive_user_required'):
                require_linux_user_session()
            mock.return_value = before

    def test_foreign_terminal_background_or_unverifiable_state_is_closed(self):
        for name, value, code in [('os.tcgetpgrp', 99, 'linux_user_session_required'),
            ('_terminal_session', 99, 'linux_user_session_required'), ('os.isatty', False, 'private_terminal_required'),
            ('os.fstat', SimpleNamespace(st_mode=0o20620, st_uid=999, st_dev=1, st_ino=9, st_rdev=136), 'linux_user_session_required'),
            ('os.fstat', SimpleNamespace(st_mode=0o20644, st_uid=1000, st_dev=1, st_ino=9, st_rdev=136), 'linux_user_session_required')]:
            mock = self.mocks[name]
            before = mock.return_value
            mock.return_value = value
            with self.subTest(name=name), self.assertRaisesRegex(AuditInputError, '^' + code + '$'):
                require_linux_user_session()
            mock.return_value = before
        self.mocks['os.fstat'].side_effect = OSError('SYNTHETIC-PRIVATE-CANARY')
        with self.assertRaisesRegex(AuditInputError, '^linux_session_unverifiable$'): require_linux_user_session()

    def test_different_terminals_for_input_and_output_are_refused(self):
        self.mocks['os.fstat'].side_effect = [SimpleNamespace(st_mode=0o20620, st_uid=1000, st_dev=1, st_ino=i, st_rdev=136) for i in (9, 10, 9)]
        with self.assertRaisesRegex(AuditInputError, 'linux_user_session_required'): require_linux_user_session()


class LinuxProcStatusTests(unittest.TestCase):
    def test_bounded_proc_metadata_is_parsed_without_trusting_environment_variables(self):
        with patch('pathlib.Path.open', mock_open(read_data=STATUS)):
            self.assertEqual(((1000,) * 4, (1000,) * 4, [0] * 4), _process_status())
        for text in ('', STATUS + 'Uid:\t1000\n', STATUS.replace('CapEff:', 'Missing:'),
            STATUS.replace('1000', '-1'), STATUS.replace('0000000000000000', 'SYNTHETIC-PRIVATE-CANARY'), 'X' * 16385):
            with self.subTest(length=len(text)), patch('pathlib.Path.open', mock_open(read_data=text)), \
                    self.assertRaisesRegex(AuditInputError, '^linux_session_unverifiable$'): _process_status()


if __name__ == '__main__':
    unittest.main()
