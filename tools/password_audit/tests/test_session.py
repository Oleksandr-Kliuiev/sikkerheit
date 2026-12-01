"""Synthetic scope selection and consent; no real account, browser, or credential access."""
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.readers import AuditInputError, scope_document
from password_audit.session import APPLICATIONS, MESSAGES, Terminal, collect_plan, execute_plan, main, preview, require_user_terminal

ORG = '00000000-0000-4000-8000-000000000001'
ACCOUNT = 'SYNTHETIC-ACCOUNT-CANARY@example.test'
SECRET = 'SYNTHETIC-REUSED-PASSWORD-CANARY-ONLY'


class Console(Terminal):
    def __init__(self, changes=None, language='en'):
        super().__init__(language)
        values = {'account': [ACCOUNT, ''], 'service': ['app.example.test', 'mail.example.test', ''],
            'application_choice': ['1', str(APPLICATIONS.index('firefox') + 1), str(APPLICATIONS.index('other_browser') + 1)],
            'export_path': ['/private/operator/one.csv', ''], 'more': ['y', 'y', 'n'], 'minimum': [''],
            'blocklist_path': [''], 'corpus_path': [''], 'result_path': ['/private/operator/result.json'], 'scope_path': [''],
            'confirm': ['RUN']}
        values.update(changes or {})
        self.answers = {key: iter(items) for key, items in values.items()}
        self.output, self.prompts = [], []

    def say(self, key, **values):
        self.output.append(self.text(key, **values))

    def read(self, key, **values):
        self.prompts.append(key)
        return next(self.answers[key])


class SessionTests(unittest.TestCase):
    def setUp(self):
        guard = patch.object(socket.socket, 'connect', side_effect=AssertionError('Network forbidden'))
        guard.start()
        self.addCleanup(guard.stop)

    def test_selection_is_exact_missing_sources_are_kept_and_preview_is_redacted(self):
        for language in MESSAGES:
            console = Console(language=language)
            plan = collect_plan(console, ORG)
            preview(console, plan)
            self.assertIn(console.text('file_boundary'), console.output)
            self.assertEqual([ACCOUNT], plan.scope['accounts'])
            self.assertEqual(['app.example.test', 'mail.example.test'], plan.scope['services'])
            self.assertEqual(['chrome', 'firefox', 'other_browser'], [row['application'] for row in plan.scope['sources']])
            self.assertEqual({'source-1'}, set(plan.exports))
            self.assertIsNone(plan.scope_path)
            self.assertEqual(plan.scope, scope_document(json.dumps(plan.scope)))
            text = '\n'.join(console.output) + repr(plan)
            for hidden in (ACCOUNT, 'app.example.test', '/private/operator/one.csv', '/private/operator/result.json'):
                self.assertNotIn(hidden, text)

    def test_bad_or_duplicate_values_are_retried_without_echoing_them(self):
        console = Console({'account': ['\x1bBAD', ACCOUNT, ACCOUNT, ''],
            'service': ['https://SENSITIVE-SERVICE/path', '*.example.test', 'app.example.test', ''],
            'application_choice': ['9' * 10000, '1', str(APPLICATIONS.index('firefox') + 1), str(APPLICATIONS.index('other_browser') + 1)],
            'minimum': ['9' * 10000, '7', '16'], 'result_path': ['relative/PRIVATE-PATH', '/private/operator/result.json']})
        plan = collect_plan(console, ORG)
        self.assertEqual(16, plan.minimum_length)
        self.assertEqual(['app.example.test'], plan.scope['services'])
        text = '\n'.join(console.output)
        self.assertNotIn('SENSITIVE-SERVICE', text)
        self.assertNotIn('PRIVATE-PATH', text)
        self.assertNotIn(ACCOUNT, text)

    def test_duplicate_selected_paths_do_not_create_a_second_provided_source(self):
        console = Console({'application_choice': ['1', '1', '1'],
            'export_path': ['/private/operator/one.csv', '/private/operator/one.csv', ''], 'more': ['y', 'n']})
        plan = collect_plan(console, ORG)
        self.assertEqual(2, len(plan.scope['sources']))
        self.assertEqual(1, len(plan.exports))
        self.assertIn(console.text('duplicate_export'), console.output)

    def test_invalid_client_fails_before_any_account_prompt(self):
        console = Console()
        with self.assertRaises(AuditInputError): collect_plan(console, 'SENSITIVE-INVALID-CLIENT')
        self.assertEqual([], console.prompts)

    def test_same_result_and_scope_path_is_rejected(self):
        console = Console({'scope_path': ['/private/operator/result.json']})
        with self.assertRaisesRegex(AuditInputError, 'distinct_output_paths_required'): collect_plan(console, ORG)

    def test_source_count_cannot_exceed_32(self):
        console = Console({'application_choice': ['1'] * 32, 'export_path': [''] * 32, 'more': ['y'] * 32})
        with self.assertRaisesRegex(AuditInputError, 'session_selection_limit'): collect_plan(console, ORG)

    def test_cancel_and_eof_do_not_create_files_or_read_exports(self):
        for answer in ('', 'run', 'no'):
            console = Console({'confirm': [answer]})
            with patch('password_audit.session.Terminal', return_value=console), patch('password_audit.session.require_user_terminal'), \
                    patch('password_audit.session.PrivateOutputs') as writes, patch('password_audit.session.load_batch_exports') as reads:
                self.assertEqual(2, main(['--organization-id', ORG, '--language', 'en']))
            reads.assert_not_called()
            writes.assert_not_called()
        console = Console()
        with patch('password_audit.session.Terminal', return_value=console), patch('password_audit.session.require_user_terminal'), \
                patch.object(console, 'read', side_effect=EOFError), patch('password_audit.session.execute_plan') as execute:
            self.assertEqual(2, main(['--organization-id', ORG]))
            execute.assert_not_called()

    def test_terminal_refuses_echo_fallback_and_noninteractive_or_root_execution(self):
        import getpass
        import warnings
        def fallback(*_args, **_kwargs):
            warnings.warn('SYNTHETIC-PRIVATE-CANARY', getpass.GetPassWarning)
            raise AssertionError('Must not read after the warning')
        with patch('password_audit.session.getpass.getpass', side_effect=fallback):
            with self.assertRaisesRegex(AuditInputError, '^private_terminal_required$'): Terminal('en').read('account', number=1)
        if os.name == 'posix':
            with patch('password_audit.session.os.getuid', return_value=0):
                with self.assertRaisesRegex(AuditInputError, 'interactive_user_required'): require_user_terminal()
            with patch('password_audit.session.os.getuid', return_value=1000), patch('password_audit.session.os.geteuid', return_value=1000), \
                    patch('password_audit.session.sys.stdin.isatty', return_value=False):
                with self.assertRaisesRegex(AuditInputError, 'private_terminal_required'): require_user_terminal()
        with patch('password_audit.session.sys.platform', 'win32'):
            with self.assertRaisesRegex(AuditInputError, 'platform_file_privacy_not_qualified'): require_user_terminal()

    def test_session_is_rechecked_after_run_before_export_or_output_access(self):
        console = Console()
        with patch('password_audit.session.Terminal', return_value=console), \
                patch('password_audit.session.require_user_terminal', side_effect=[None, AuditInputError('linux_user_session_required')]) as check, \
                patch('password_audit.session.execute_plan') as execute:
            self.assertEqual(1, main(['--organization-id', ORG, '--language', 'en']))
            self.assertEqual(2, check.call_count)
            execute.assert_not_called()

    def test_all_languages_have_identical_keys_and_placeholders(self):
        for language, messages in MESSAGES.items():
            self.assertEqual(set(MESSAGES['en']), set(messages))
            for key, text in messages.items():
                self.assertTrue(text.strip(), (language, key))
                self.assertEqual(re.findall(r'\{\w+\}', MESSAGES['en'][key]), re.findall(r'\{\w+\}', text), (language, key))

    @unittest.skipUnless(os.name == 'posix', 'Qualified POSIX file guards only')
    def test_real_synthetic_files_roundtrip_optional_scope_and_output_failure_precedes_secret_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second, result_path, scope_path = (root / name for name in ('one.csv', 'two.csv', 'result.json', 'scope.json'))
            for path, service in ((first, 'app.example.test'), (second, 'mail.example.test')):
                path.write_text(f'url,username,password\nhttps://{service},{ACCOUNT},{SECRET}\n')
                path.chmod(0o600)
            changes = {'application_choice': ['1', str(APPLICATIONS.index('firefox') + 1)], 'export_path': [str(first), str(second)],
                'more': ['y', 'n'], 'result_path': [str(result_path)], 'scope_path': [str(scope_path)]}
            plan = collect_plan(Console(changes), ORG)
            before = {path: path.read_bytes() for path in (first, second)}
            result = execute_plan(plan)
            self.assertEqual(2, result['summary']['reusedEntries'])
            self.assertIsNone(result['summary']['exposedEntries'])
            self.assertNotIn(ACCOUNT, result_path.read_text())
            self.assertNotIn(SECRET, result_path.read_text())
            self.assertEqual(plan.scope, scope_document(scope_path.read_text()))
            self.assertEqual(0o600, scope_path.stat().st_mode & 0o777)
            self.assertEqual(before, {path: path.read_bytes() for path in before})
            with patch('password_audit.session.load_batch_exports') as reads, self.assertRaises(FileExistsError): execute_plan(plan)
            reads.assert_not_called()
            self.assertEqual(result, json.loads(result_path.read_text()))

    @unittest.skipUnless(os.name == 'posix', 'Qualified POSIX file guards only')
    def test_bad_export_rolls_back_new_outputs_and_does_not_change_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'bad.csv'
            source.write_text('SYNTHETIC-INVALID-EXPORT-CANARY')
            source.chmod(0o600)
            console = Console({'application_choice': ['1'], 'export_path': [str(source)], 'more': ['n'],
                'result_path': [str(root / 'result.json')], 'scope_path': [str(root / 'scope.json')]})
            plan = collect_plan(console, ORG)
            with self.assertRaises(AuditInputError): execute_plan(plan)
            self.assertEqual([source], list(root.iterdir()))
            self.assertEqual('SYNTHETIC-INVALID-EXPORT-CANARY', source.read_text())


if __name__ == '__main__':
    unittest.main()
