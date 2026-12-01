"""Opt-in real Win64 tests on synthetic files in the existing ordinary desktop console.

Run this file directly with -I and SIKKERHEIT_WINDOWS_NATIVE=1. No service/ACL outside
the newly created test directory is changed. A failed prerequisite is a failure, not a skip.
"""
import base64
import ctypes as c
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from uuid import uuid4

sys.dont_write_bytecode = True
TOOLS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(TOOLS))
from password_audit.private_output import PrivateOutputs, write_private_json
from password_audit.readers import AuditInputError, private_text
from password_audit.session import SessionPlan, execute_plan, require_user_terminal
from password_audit.windows_api import BOOL, DWORD, PTR, api, fail
from password_audit.windows_files import open_private
from password_audit.windows_session import current_user

ENABLED = sys.platform == 'win32' and os.environ.get('SIKKERHEIT_WINDOWS_NATIVE') == '1'
SYNTHETIC = 'SYNTHETIC-ONLY-PASSWORD-42'
ACCOUNT = 'worker@example.test'
CSV = f'name,url,username,password\nWork,https://app.example.test,{ACCOUNT},{SYNTHETIC}\n'


def set_test_acl(path, sddl):
    """Called only for this test's newly created synthetic directory and its own children."""
    security, kernel = api()['advapi32'], api()['kernel32']
    function = security.SetFileSecurityW
    function.restype, function.argtypes = BOOL, [c.c_wchar_p, DWORD, PTR]
    descriptor = PTR()
    if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, c.byref(descriptor), None):
        fail()
    try:
        if not function(str(path), 0x80000004, descriptor):  # DACL + PROTECTED_DACL
            fail()
    finally:
        kernel.LocalFree(descriptor)


@unittest.skipUnless(ENABLED, 'Requires explicit native Windows console run; no Windows qualification on POSIX')
class WindowsNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_user_terminal()
        cls.user = current_user()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sikkerheit-password-native-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.safe = f'D:P(A;OICI;FA;;;{self.user.sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        set_test_acl(self.root, self.safe)

    def source(self, name='export.csv', content=CSV):
        path = self.root / name
        native = open_private(path, output=True)
        try:
            native.write(content.encode('utf-8'))
        finally:
            native.close()
        return path

    def test_actual_console_and_private_ntfs_file_roundtrip(self):
        require_user_terminal()
        source = self.source()
        self.assertEqual(CSV, private_text(source, 4096))
        with self.assertRaisesRegex(AuditInputError, 'input_size_limit'): private_text(source, 5)
        target = self.root / 'result.json'
        write_private_json(target, {'synthetic': True})
        self.assertEqual({'synthetic': True}, json.loads(private_text(target, 4096)))

    def test_null_and_broad_dacls_on_selected_files_are_refused(self):
        for index, sddl in enumerate(('D:NO_ACCESS_CONTROL', self.safe + '(A;;FR;;;WD)',
                self.safe + '(A;;WD;;;AU)', self.safe + '(A;;SD;;;BU)')):
            source = self.source(f'unsafe-{index}.csv')
            set_test_acl(source, sddl)
            with self.assertRaisesRegex(AuditInputError, 'private_windows_acl_required'):
                private_text(source, 4096)

    def test_parent_broad_acl_is_not_repaired_and_no_output_is_created(self):
        set_test_acl(self.root, self.safe + '(A;;FA;;;WD)')
        try:
            with self.assertRaisesRegex(AuditInputError, 'private_windows_acl_required'):
                write_private_json(self.root / 'refused.json', {'synthetic': True})
            self.assertFalse((self.root / 'refused.json').exists())
        finally:
            set_test_acl(self.root, self.safe)

    def test_hard_links_and_duplicate_physical_input_are_refused(self):
        source = self.source()
        seen = set()
        private_text(source, 4096, seen=seen)
        with self.assertRaisesRegex(AuditInputError, 'duplicate_export_file'): private_text(source, 4096, seen=seen)
        os.link(source, self.root / 'hard.csv')
        with self.assertRaisesRegex(AuditInputError, 'unsafe_windows_file'): private_text(source, 4096)

    def test_directory_junction_is_refused_without_following_it(self):
        target = self.root / 'target'
        target.mkdir()
        source = target / 'export.csv'
        native = open_private(source, output=True)
        try:
            native.write(CSV.encode())
        finally:
            native.close()
        junction = self.root / 'junction'
        # Existing Windows PowerShell only, no execution-policy bypass or elevated process.
        literal = lambda path: "'" + str(path).replace("'", "''") + "'"
        script = '$ErrorActionPreference="Stop"; New-Item -ItemType Junction -Path ' + literal(junction) \
            + ' -Target ' + literal(target) + ' | Out-Null'
        powershell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
        completed = subprocess.run([str(powershell), '-NoProfile', '-NonInteractive', '-EncodedCommand',
            base64.b64encode(script.encode('utf-16-le')).decode('ascii')], capture_output=True, timeout=20)
        self.assertEqual(0, completed.returncode, 'synthetic_junction_creation_failed')
        try:
            with self.assertRaisesRegex(AuditInputError, 'unsafe_windows_file'):
                private_text(junction / 'export.csv', 4096)
            self.assertEqual(CSV, private_text(source, 4096))
        finally:
            junction.rmdir()  # Remove this junction itself, preserving the target and its synthetic file.

    def test_source_handle_blocks_concurrent_write_and_delete(self):
        source = self.source()
        native = open_private(source)
        try:
            with self.assertRaises(OSError): source.write_text('SYNTHETIC-REPLACEMENT')
            with self.assertRaises(OSError): source.unlink()
        finally:
            native.close()
        self.assertEqual(CSV, source.read_text())

    def test_existing_output_is_preserved_and_partial_batch_rolls_back(self):
        existing = self.source('existing.json', 'SYNTHETIC-EXISTING')
        fresh = self.root / 'new.json'
        with self.assertRaises(FileExistsError):
            with PrivateOutputs({'first': fresh, 'second': existing}): pass
        self.assertFalse(fresh.exists())
        self.assertEqual('SYNTHETIC-EXISTING', existing.read_text())
        with self.assertRaises(KeyboardInterrupt):
            with PrivateOutputs({'result': fresh}) as outputs:
                outputs.write('result', {'synthetic': True})
                raise KeyboardInterrupt
        self.assertFalse(fresh.exists())

    def test_output_handle_blocks_path_replacement_and_incomplete_output_is_removed(self):
        target = self.root / 'output.json'
        with self.assertRaisesRegex(AuditInputError, 'incomplete_output_operation'):
            with PrivateOutputs({'result': target}):
                with self.assertRaises(OSError): target.rename(self.root / 'moved.json')
                with self.assertRaises(OSError): target.unlink()
        self.assertFalse(target.exists())

    def test_redirected_child_is_refused_before_prompt_or_export_access(self):
        command = 'import sys;sys.path.insert(0,sys.argv[1]);from password_audit.session import main;raise SystemExit(main(sys.argv[2:]))'
        result = subprocess.run([sys.executable, '-I', '-c', command, str(TOOLS), '--organization-id', str(uuid4()),
            '--language', 'en'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        self.assertEqual(1, result.returncode)
        self.assertIn(b'private interactive terminal', result.stdout)
        self.assertNotIn(b'Work account', result.stdout)
        self.assertNotIn(SYNTHETIC.encode(), result.stdout + result.stderr)

    def test_bound_batch_roundtrip_uses_same_output_guards_without_leaking_secrets(self):
        source = self.source()
        scope = {'schemaVersion': 'password-audit-scope-v2', 'organizationId': str(uuid4()),
            'scopeId': str(uuid4()), 'accounts': [ACCOUNT], 'services': ['app.example.test'],
            'sources': [{'sourceId': 'source-1', 'application': 'chrome'}]}
        target = self.root / 'result.json'
        result = execute_plan(SessionPlan(scope, {'source-1': source}, target, None, 15, None, None))
        self.assertEqual(1, result['scope']['checkedEntries'])
        text = private_text(target, 4 * 1024 * 1024)
        self.assertNotIn(SYNTHETIC, text)
        self.assertNotIn(ACCOUNT, text)
        self.assertNotIn(self.user.sid, text)


if __name__ == '__main__':
    if not ENABLED:
        raise SystemExit('native_windows_console_and_explicit_opt_in_required')
    unittest.main(verbosity=2)
