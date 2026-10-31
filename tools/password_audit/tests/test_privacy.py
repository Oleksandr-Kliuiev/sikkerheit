import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.privacy import no_extended_acl
from password_audit.readers import AuditInputError, private_text


class PrivacyTests(unittest.TestCase):
    def test_darwin_unknown_failure_is_closed_and_acl_allocation_is_freed(self):
        import ctypes
        library = MagicMock()
        def denied(*_):
            ctypes.set_errno(errno.EACCES)
            return None
        library.acl_get_fd_np.side_effect = denied
        with patch('password_audit.privacy.sys.platform', 'darwin'), patch('password_audit.privacy.ctypes.CDLL', return_value=library):
            with self.assertRaisesRegex(AuditInputError, '^input_acl_unverifiable$'): no_extended_acl(1)
            library.acl_get_fd_np.side_effect = None
            library.acl_get_fd_np.return_value = 42
            with self.assertRaisesRegex(AuditInputError, '^extended_input_acl_not_allowed$'): no_extended_acl(1)
            library.acl_free.assert_called_once_with(42)

    def test_linux_acl_or_inspection_error_cannot_pass_as_private(self):
        with patch('password_audit.privacy.sys.platform', 'linux'), \
                patch('password_audit.linux_privacy.filesystem_kind', return_value='tmpfs'), \
                patch('password_audit.privacy.os.getxattr', create=True) as get:
            get.return_value = b'synthetic-acl'
            with self.assertRaisesRegex(AuditInputError, 'extended_input_acl_not_allowed'): no_extended_acl(1)
            for code in (errno.EACCES, errno.ENOTSUP, errno.EBADF):
                get.side_effect = OSError(code, 'SYNTHETIC-PRIVATE-CANARY')
                with self.assertRaisesRegex(AuditInputError, '^input_acl_unverifiable$'): no_extended_acl(1)
            get.side_effect = OSError(errno.ENODATA, 'No ACL')
            no_extended_acl(1)

    def test_unqualified_platform_is_closed(self):
        with patch('password_audit.privacy.sys.platform', 'unqualified'):
            with self.assertRaisesRegex(AuditInputError, 'platform_file_privacy_not_qualified'): no_extended_acl(1)

    @unittest.skipUnless(sys.platform == 'darwin', 'Actual Darwin ACL test, own synthetic temporary file only')
    def test_native_macos_mode_600_with_extended_read_acl_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'synthetic.txt'
            source.write_text('SYNTHETIC-NOT-A-USER-PASSWORD')
            source.chmod(0o600)
            self.assertEqual('SYNTHETIC-NOT-A-USER-PASSWORD', private_text(source, 100))
            subprocess.run(['/bin/chmod', '+a', 'everyone allow read', str(source)], check=True, capture_output=True)
            self.assertEqual(0o600, source.stat().st_mode & 0o777)
            with self.assertRaisesRegex(AuditInputError, '^extended_input_acl_not_allowed$'): private_text(source, 100)
            subprocess.run(['/bin/chmod', '-N', str(source)], check=True, capture_output=True)
            self.assertEqual('SYNTHETIC-NOT-A-USER-PASSWORD', private_text(source, 100))


if __name__ == '__main__':
    unittest.main()
