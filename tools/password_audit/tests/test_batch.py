"""Synthetic exports only. Browser names declare intended adapters, not native qualification."""
import csv as csv_module
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from password_audit.audit import main
from password_audit.batch import CATALOG, batch_demo, batch_screen
from password_audit.readers import AuditInputError, scope_document

ORG = '00000000-0000-4000-8000-000000000001'
SECRET = 'Synthetic-Shared-Canary-Password-Only'


def scope(apps=('chrome', 'firefox')):
    return {'schemaVersion': 'password-audit-scope-v2', 'organizationId': ORG,
        'scopeId': '00000000-0000-4000-8000-000000000042', 'accounts': ['worker@example.test'],
        'services': ['app.example.test', 'mail.example.test'],
        'sources': [{'sourceId': 'source-' + str(i + 1), 'application': app} for i, app in enumerate(apps)]}


def csv(service='app.example.test'):
    return f'url,username,password\nhttps://{service}/private,worker@example.test,{SECRET}\n'


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.network = patch.object(socket.socket, 'connect', side_effect=AssertionError('Network forbidden'))
        self.network.start()
        self.addCleanup(self.network.stop)

    def test_cross_browser_reuse_and_duplicate_copies_keep_account_service_semantics(self):
        selected = scope(('chrome', 'firefox', 'edge'))
        result = batch_screen(selected, {'source-1': csv(), 'source-2': csv('mail.example.test'), 'source-3': csv()})
        self.assertEqual(3, result['summary']['reusedEntries'])
        self.assertTrue(all(row['otherAccountsSharingPassword'] == 1 for row in result['entries']))
        same_account = batch_screen(selected, {'source-1': csv(), 'source-2': csv(), 'source-3': csv()})
        self.assertEqual(0, same_account['summary']['reusedEntries'])
        self.assertEqual('screened', same_account['assessmentStatus'])
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertNotIn('worker@example.test', json.dumps(result))
        self.assertNotIn('/private', json.dumps(result))

    def test_missing_and_unsupported_sources_remain_explicit(self):
        result = batch_screen(scope(('chrome', 'safari', 'other_browser')), {'source-1': csv()})
        self.assertEqual(['screened', 'not_provided', 'unsupported'], [row['status'] for row in result['sources']])
        self.assertEqual('partial', result['assessmentStatus'])
        self.assertEqual(1, result['scope']['sourceRows'])
        empty = batch_screen(scope(('chrome', 'tor')), {})
        self.assertEqual('no_scoped_entries', empty['assessmentStatus'])
        self.assertEqual(['not_provided', 'unsupported'], [row['status'] for row in empty['sources']])

    def test_each_declared_parser_family_accepts_its_synthetic_shape_only(self):
        for app, metadata in CATALOG.items():
            if not metadata['format']:
                continue
            with self.subTest(app=app):
                text = csv()
                if metadata['format'] == 'apple':
                    text = f'Title,URL,Username,Password,Notes,OTPAuth\nExample,https://app.example.test,worker@example.test,{SECRET},{SECRET},{SECRET}\n'
                elif metadata['format'] == 'bitwarden':
                    text = f'type,login_uri,login_username,login_password\nlogin,https://app.example.test,worker@example.test,{SECRET}\n'
                result = batch_screen(scope((app,)), {'source-1': text})
                self.assertEqual(1, result['scope']['checkedEntries'])
                self.assertEqual('not_checked', result['entries'][0]['mfaStatus'])
                self.assertNotIn(SECRET, json.dumps(result))

    def test_four_synthetic_formats_preserve_quoted_secrets_without_leaking_them(self):
        secret = 'Synthetic, quoted "password"\nsecond line'
        def make(headers, values):
            output = io.StringIO(newline='')
            writer = csv_module.writer(output, lineterminator='\r\n')
            writer.writerow(headers)
            writer.writerow(values)
            return output.getvalue()
        sources = {
            'source-1': make(['url', 'username', 'password'], ['https://app.example.test/private?x=1', 'worker@example.test', secret]),
            'source-2': make(['url', 'username', 'password', 'httpRealm'], ['https://mail.example.test/path', 'worker@example.test', secret, 'ignored']),
            'source-3': make(['Title', 'URL', 'Username', 'Password', 'Notes', 'OTPAuth'], ['private title', 'https://app.example.test', 'worker@example.test', secret, 'private note', 'private totp']),
            'source-4': make(['type', 'login_uri', 'login_username', 'login_password'], ['login', 'https://mail.example.test', 'worker@example.test', secret]),
        }
        result = batch_screen(scope(('chrome', 'firefox', 'safari', 'bitwarden')), sources)
        self.assertEqual(4, result['scope']['checkedEntries'])
        self.assertEqual(4, result['summary']['reusedEntries'])
        self.assertTrue(all(entry['otherAccountsSharingPassword'] == 1 for entry in result['entries']))
        encoded = json.dumps(result)
        for sensitive in (secret, 'worker@example.test', 'private title', 'private note', 'private totp', '/private?x=1'):
            self.assertNotIn(sensitive, encoded)
        self.assertTrue(all(entry['mfaStatus'] == 'not_checked' for entry in result['entries']))

    def test_apple_url_case_variants_do_not_leak_notes_or_totp(self):
        for column in ('URL', 'Url'):
            text = f'Title,{column},Username,Password,Notes,OTPAuth\nExample,https://app.example.test,worker@example.test,,{SECRET},{SECRET}\n'
            result = batch_screen(scope(('safari',)), {'source-1': text})
            self.assertEqual(1, result['scope']['passwordUnavailableEntries'])
            self.assertEqual('partial', result['assessmentStatus'])
            self.assertNotIn(SECRET, json.dumps(result))
        with self.assertRaises(AuditInputError):
            batch_screen(scope(('safari',)), {'source-1': 'URL,Url,Username,Password\nhttps://a,https://b,c,d'})

    def test_scope_binding_and_source_list_are_closed(self):
        for change in [{'organizationId': 'wrong'}, {'scopeId': 'wrong'}, {'extra': SECRET}, {'sources': []},
            {'sources': [{'sourceId': 'source-1', 'application': 'unknown-browser'}]},
            {'sources': [{'sourceId': 'source-33', 'application': 'chrome'}]},
            {'sources': [{'sourceId': 'source-1', 'application': 'chrome'}] * 2}]:
            with self.subTest(change=change), self.assertRaises(AuditInputError):
                scope_document(json.dumps({**scope(), **change}))
        self.assertEqual(ORG, scope_document(json.dumps(scope()))['organizationId'])
        for selected, exports in [(scope(), {'source-3': csv()}), (scope(('tor',)), {'source-1': csv()})]:
            with self.assertRaises(AuditInputError): batch_screen(selected, exports)

    def test_aggregate_caps_prevent_several_small_files_bypassing_limits(self):
        many = 'url,username,password\n' + 'https://app.example.test,worker@example.test,demo\n' * 2501
        with self.assertRaisesRegex(AuditInputError, 'batch_entry_count_limit'):
            batch_screen(scope(), {'source-1': many, 'source-2': many})
        with self.assertRaisesRegex(AuditInputError, 'batch_size_limit'):
            batch_screen(scope(), {'source-1': 'x' * (20 * 1024 * 1024 + 1)})

    def test_shared_portal_fixture_matches_the_real_engine_without_secrets(self):
        fixture = json.loads((ROOT / 'tools/password_audit/examples/multi-browser-demo.json').read_text())
        result = batch_demo(ORG)
        result['observedAt'] = fixture['observedAt']
        self.assertEqual(fixture, result)
        self.assertEqual({'policyFlaggedEntries': 1, 'reusedEntries': 2, 'exposedEntries': 2}, fixture['summary'])

    @unittest.skipUnless(os.name == 'posix', 'POSIX privacy path only')
    def test_bound_cli_and_declared_source_argument_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selected, first, second = root / 'scope.json', root / 'one.csv', root / 'two.csv'
            selected.write_text(json.dumps(scope()))
            first.write_text(csv())
            second.write_text(csv('mail.example.test'))
            for path in (selected, first, second): path.chmod(0o600)
            args = ['--scope', str(selected), '--export', 'source-1=' + str(first), '--export', 'source-2=' + str(second)]
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(0, main(args))
            result = json.loads(output.getvalue())
            self.assertEqual('password-audit-local-v2', result['schemaVersion'])
            self.assertEqual(2, result['summary']['reusedEntries'])
            self.assertNotIn(str(root), output.getvalue())
            for extra in [['--export', 'source-1=' + str(first)], ['--export', 'source-3=' + SECRET],
                          ['--input', str(first), '--format', 'chromium']]:
                with self.assertRaises(AuditInputError): main(args + extra)


if __name__ == '__main__':
    unittest.main()
