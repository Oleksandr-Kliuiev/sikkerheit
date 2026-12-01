import contextlib
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.qualify_windows import main, run
from password_audit import windows_probe


class WindowsQualificationSafetyTests(unittest.TestCase):
    def test_plan_performs_no_network_or_file_writes(self):
        args = ['qualify_windows.py', '--work', '/not-accessed', '--python-archive', '/not-accessed/python.zip',
            '--python-sha256', 'a' * 64]
        with patch.object(sys, 'argv', args), patch('subprocess.run') as command, contextlib.redirect_stdout(io.StringIO()) as output:
            main()
        command.assert_not_called()
        self.assertIn('"downloads": false', output.getvalue())
        self.assertIn('"requiresUnlockedExistingDesktop": true', output.getvalue())

    def test_changed_or_linked_python_archive_is_refused_before_ssh(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); archive = root / 'python.zip'; archive.write_bytes(b'synthetic-archive')
            with patch('subprocess.run') as command:
                with self.assertRaises(ValueError): run(root, archive, '0' * 64)
                link = root / 'link.zip'; link.symlink_to(archive)
                with self.assertRaises(ValueError): run(root, link, hashlib.sha256(archive.read_bytes()).hexdigest())
            command.assert_not_called()
            self.assertEqual({'python.zip', 'link.zip'}, {p.name for p in root.iterdir()})

    def test_probe_without_native_opt_in_cannot_create_fixtures(self):
        with patch.dict('os.environ', {}, clear=True), patch.object(sys, 'argv', ['windows_probe.py', '/not-accessed']), \
                patch.object(windows_probe, 'require_user_terminal') as guard:
            with self.assertRaisesRegex(RuntimeError, 'explicit_opt_in'): windows_probe.main()
        guard.assert_not_called()


if __name__ == '__main__': unittest.main()
