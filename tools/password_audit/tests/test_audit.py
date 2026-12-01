import csv
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from password_audit.audit import demo, main
from password_audit.engine import screen
from password_audit.readers import AuditInputError, Login, private_text, read_export, scope_document

SCOPE = {'schemaVersion': 'password-audit-scope-v1', 'accounts': ['worker@example.test'],
         'services': ['app.example.test', 'mail.example.test']}
SECRET = 'Never-Expose-This-Synthetic-Canary-19'


def export(rows, fields=('name', 'url', 'username', 'password')):
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(fields)
    writer.writerows(rows)
    return output.getvalue()


class PasswordAuditTests(unittest.TestCase):
    def setUp(self):
        self.network = patch.object(socket.socket, 'connect', side_effect=AssertionError('Network forbidden'))
        self.network.start()
        self.addCleanup(self.network.stop)

    def test_demo_is_scoped_and_contains_neither_passwords_nor_hashes(self):
        result = demo()
        self.assertEqual('synthetic_demo', result['mode'])
        self.assertEqual('partial', result['assessmentStatus'])
        self.assertEqual('not_verified', result['sourceFreshness'])
        self.assertEqual({'policyFlaggedEntries': 1, 'reusedEntries': 2, 'exposedEntries': 2}, result['summary'])
        self.assertEqual(1, result['scope']['excludedRows'])
        self.assertEqual(1, result['scope']['passwordUnavailableEntries'])
        serialized = json.dumps(result)
        for value in ['Synthetic-Reused-Password-Only', 'excluded-demo-secret', 'weak-demo', 'worker@example.test']:
            self.assertNotIn(value, serialized)
            self.assertNotIn(hashlib.sha1(value.encode(), usedforsecurity=False).hexdigest().upper(), serialized)
        self.assertTrue(all(row['mfaStatus'] == 'not_checked' for row in result['entries']))

    def test_reuse_ignores_duplicate_entries_of_the_same_account(self):
        rows = [Login(1, 'a', 'app.example.test', SECRET), Login(2, 'a', 'app.example.test', SECRET)]
        result = screen(rows, {'sourceRows': 2, 'excludedRows': 0, 'unmappedRows': 0}, 'chromium')
        self.assertEqual(0, result['summary']['reusedEntries'])
        self.assertIsNone(result['summary']['exposedEntries'])
        self.assertEqual('not_checked', result['entries'][0]['breachStatus'])
        self.assertNotIn(SECRET, repr(rows))

    def test_policy_and_corpus_are_exact_and_do_not_normalize_passwords(self):
        first, second = 'Caf\u00e9-long-synthetic-password', 'Cafe\u0301-long-synthetic-password'
        rows = [Login(1, 'a', 'app.example.test', first), Login(2, 'a', 'mail.example.test', second)]
        corpus = hashlib.sha1(first.encode(), usedforsecurity=False).hexdigest() + ':1'
        result = screen(rows, {'sourceRows': 2, 'excludedRows': 0, 'unmappedRows': 0}, 'chromium', blocklist={first}, corpus=corpus)
        self.assertEqual(1, result['summary']['policyFlaggedEntries'])
        self.assertEqual(1, result['summary']['exposedEntries'])
        self.assertEqual(0, result['summary']['reusedEntries'])
        self.assertEqual('not_found_in_supplied_corpus', result['entries'][1]['breachStatus'])

    def test_browser_export_selects_exact_account_and_service_without_returning_url_paths(self):
        text = export([('Work', 'https://app.example.test/login?secret=' + SECRET, SCOPE['accounts'][0], SECRET),
            ('Personal', 'https://app.example.test', 'personal@example.test', SECRET),
            ('Other', 'https://elsewhere.example.test', SCOPE['accounts'][0], SECRET),
            ('Malformed', 'file:///private/' + SECRET, SCOPE['accounts'][0], SECRET)])
        logins, coverage = read_export(text, 'chromium', SCOPE)
        self.assertEqual(1, len(logins))
        self.assertEqual({'sourceRows': 4, 'excludedRows': 2, 'unmappedRows': 1}, coverage)
        self.assertEqual('partial', screen(logins, coverage, 'chromium')['assessmentStatus'])
        self.assertNotIn(SECRET, json.dumps(screen(logins, coverage, 'chromium')))

    def test_bitwarden_skips_notes_and_does_not_infer_mfa_from_totp(self):
        fields = ('type', 'login_uri', 'login_username', 'login_password', 'login_totp', 'notes')
        text = export([('login', 'app.example.test', SCOPE['accounts'][0], SECRET, SECRET, SECRET),
            ('note', '', '', '', '', SECRET)], fields)
        logins, coverage = read_export(text, 'bitwarden', SCOPE)
        result = screen(logins, coverage, 'bitwarden')
        self.assertEqual(1, coverage['excludedRows'])
        self.assertEqual('not_checked', result['entries'][0]['mfaStatus'])
        self.assertNotIn(SECRET, json.dumps(result))

    def test_firefox_multiline_export_and_empty_password_are_supported(self):
        text = export([('https://app.example.test', SCOPE['accounts'][0], 'multi\nline-password'),
            ('https://mail.example.test', SCOPE['accounts'][0], '')], ('url', 'username', 'password'))
        logins, coverage = read_export(text, 'firefox', SCOPE)
        result = screen(logins, coverage, 'firefox')
        self.assertEqual(2, len(logins))
        self.assertEqual(1, result['scope']['passwordUnavailableEntries'])
        self.assertEqual([], result['entries'][1]['policyFlags'])

    def test_unsupported_duplicate_and_malformed_columns_fail_without_echoing_content(self):
        for text in ['url,username,password,password\na,b,c,d', 'url,username,password,secret\na,b,c,' + SECRET,
                     'url,username,password\na,b,c,extra', 'url,username,password\na,b']:
            with self.subTest(text=text[:25]), self.assertRaises(AuditInputError) as caught:
                read_export(text, 'chromium', SCOPE)
            self.assertNotIn(SECRET, str(caught.exception))

    def test_scope_must_explicitly_select_accounts_and_canonical_services(self):
        for change in [{'accounts': []}, {'services': ['*.example.test']}, {'services': ['app.example.test/path']},
                       {'services': ['https://app.example.test']}, {'accounts': ['worker\n@example.test']},
                       {'services': ['app.example.test', 'app.example.test']}, {'unknown': SECRET}]:
            with self.subTest(change=change), self.assertRaises(AuditInputError):
                scope_document(json.dumps({**SCOPE, **change}))
        with self.assertRaises(AuditInputError):
            scope_document('{"schemaVersion":"password-audit-scope-v1","accounts":[],"accounts":["a"],"services":["example.test"]}')

    def test_invalid_corpus_and_policy_are_rejected(self):
        coverage = {'sourceRows': 0, 'excludedRows': 0, 'unmappedRows': 0}
        for value in ['', SECRET, 'A' * 40 + ':0', 'A' * 40 + ':1\n' + SECRET]:
            with self.subTest(value=value[:5]), self.assertRaises(AuditInputError):
                screen([], coverage, 'chromium', corpus=value)
        for minimum in [0, 7, 129, True]:
            with self.assertRaises(AuditInputError):
                screen([], coverage, 'chromium', minimum_length=minimum)
        self.assertEqual('no_scoped_entries', screen([], coverage, 'chromium')['assessmentStatus'])

    @unittest.skipIf(sys.platform == 'win32', 'Foreign-runtime refusal; native Windows has separate opt-in tests')
    def test_fake_windows_name_does_not_enable_native_file_access(self):
        with patch('password_audit.readers.os.name', 'nt'), self.assertRaisesRegex(AuditInputError, 'platform_file_privacy_not_qualified'):
            private_text('not-read', 1)

    @unittest.skipUnless(os.name == 'posix', 'POSIX file privacy; Windows ACL path is not qualified')
    def test_input_owner_permissions_links_and_size_are_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'export.csv'
            source.write_text(SECRET)
            source.chmod(0o600)
            self.assertEqual(SECRET, private_text(source, 100))
            with self.assertRaises(AuditInputError): private_text(source, 1)
            source.chmod(0o644)
            with self.assertRaises(AuditInputError): private_text(source, 100)
            source.chmod(0o600)
            (root / 'link').symlink_to(source)
            with self.assertRaises(AuditInputError): private_text(root / 'link', 100)
            os.link(source, root / 'hardlink')
            with self.assertRaises(AuditInputError): private_text(source, 100)
            with self.assertRaises(AuditInputError): private_text(root, 100)

    @unittest.skipUnless(os.name == 'posix', 'POSIX output test; native Windows has separate opt-in tests')
    def test_demo_cli_never_accepts_secret_inputs_and_output_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'result.json'
            self.assertEqual(0, main(['--demo', '--output', str(target)]))
            if os.name == 'posix': self.assertEqual(0o600, target.stat().st_mode & 0o777)
            before = target.read_bytes()
            with self.assertRaises(FileExistsError): main(['--demo', '--output', str(target)])
            self.assertEqual(before, target.read_bytes())
            with self.assertRaises(AuditInputError): main(['--demo', '--input', SECRET])

    @unittest.skipUnless(os.name == 'posix', 'POSIX explicit-export prototype')
    def test_cli_audits_a_private_export_and_rejects_errors_without_secret_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope, source = root / 'scope.json', root / 'export.csv'
            scope.write_text(json.dumps(SCOPE))
            source.write_text(export([('Work', 'https://app.example.test/' + SECRET, SCOPE['accounts'][0], SECRET)]))
            for path in [scope, source]: path.chmod(0o600)
            args = [sys.executable, '-I', str(ROOT / 'tools/password_audit/audit.py'), '--input', str(source),
                    '--scope', str(scope), '--format', 'chromium']
            result = subprocess.run(args, capture_output=True, text=True, check=False)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(1, json.loads(result.stdout)['scope']['checkedEntries'])
            self.assertNotIn(SECRET, result.stdout + result.stderr)
            source.write_text(SECRET)
            result = subprocess.run(args, capture_output=True, text=True, check=False)
            self.assertEqual(1, result.returncode)
            self.assertEqual('', result.stdout)
            self.assertNotIn(SECRET, result.stderr)


if __name__ == '__main__':
    unittest.main()
