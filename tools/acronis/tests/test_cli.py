import contextlib
from copy import deepcopy
import io
import json
import sys
from unittest.mock import Mock, patch

from acronis_support import CREDENTIALS, NOW, OTHER, PRIVATE, SECRET, TOKEN, OfflineCase, Response, adapter, client, config, page, resource, save_credentials, settings, task, token_response


class CliTests(OfflineCase):
    def invoke(self, conf=None, responses=(), fetch=True, credentials=True, output=True, existing=False):
        conf = config() if conf is None else conf
        self.sequence = getattr(self, 'sequence', 0) + 1
        prefix = str(self.sequence)
        conf_path = self.private(prefix + '-config.json', conf)
        cred_path = self.private(prefix + '-credentials.json', CREDENTIALS)
        destination = self.directory / (prefix + '-draft.json')
        if existing:
            settings.save_new(destination, {'existing': 'preserve'})
        argv = ['collect.py', '--config', str(conf_path)]
        if fetch:
            argv.append('--fetch')
        if credentials:
            argv += ['--credentials', str(cred_path)]
        if output:
            argv += ['--output', str(destination)]
        script = self.http(*responses)
        clients = []

        def create(*args):
            result = client.Client(*args)
            clients.append(result)
            return result

        stream = io.StringIO()
        with patch.object(sys, 'argv', argv), patch.object(adapter, 'datetime') as clock, \
                patch.object(adapter, 'Client', side_effect=create), \
                patch.object(adapter, 'private_json', wraps=settings.private_json) as reads, contextlib.redirect_stdout(stream):
            clock.now.return_value = NOW
            status = adapter.main()
        stdout = stream.getvalue()
        for marker in (SECRET, TOKEN, PRIVATE):
            self.assertNotIn(marker, stdout)
        return status, json.loads(stdout), destination, script, clients, reads

    def test_default_plan_never_constructs_client_or_reads_credentials(self):
        status, summary, destination, script, clients, reads = self.invoke(config(enabled=False), fetch=False, credentials=False, output=False)
        self.assertEqual(0, status)
        self.assertEqual('offline_plan', summary['mode'])
        self.assertIs(summary['subscriptionActivated'], False)
        self.assertEqual([], clients)
        self.assertEqual([], script.calls)
        self.assertEqual(1, reads.call_count)
        self.assertFalse(destination.exists())

    def test_each_disabled_gate_prevents_authentication_and_credential_read(self):
        for field in ('enabled', 'readOnlyAccessConfirmed', 'mappingConfirmed'):
            conf = config()
            conf[field] = False
            with self.subTest(field=field):
                status, summary, destination, script, clients, reads = self.invoke(conf)
                self.assertEqual(1, status)
                self.assertEqual('disabled_or_access_mapping_not_qualified', summary['errorCode'])
                self.assertEqual(1, reads.call_count)
                self.assertEqual([], clients)
                self.assertEqual([], script.calls)
                self.assertFalse(destination.exists())

    def test_plan_rejects_secret_or_output_arguments_without_fetch(self):
        for credentials, output in ((True, False), (False, True)):
            with self.subTest(credentials=credentials, output=output):
                status, summary, _, script, clients, reads = self.invoke(fetch=False, credentials=credentials, output=output)
                self.assertEqual(1, status)
                self.assertEqual('credentials_and_output_require_fetch', summary['errorCode'])
                self.assertEqual([], script.calls)
                self.assertEqual([], clients)
                self.assertEqual(1, reads.call_count)

    def test_fetch_requires_both_credentials_and_output_before_http(self):
        for credentials, output in ((False, True), (True, False)):
            status, summary, _, script, _, _ = self.invoke(credentials=credentials, output=output)
            self.assertEqual(1, status)
            self.assertEqual('credentials_and_output_required', summary['errorCode'])
            self.assertEqual([], script.calls)

    def test_mocked_fetch_exports_closed_private_snapshot_using_only_allowed_operations(self):
        conf = config(restore=True)
        replies = [Response(token_response()), Response(resource(conf)), Response(page([task()], 'next+/=')),
            Response(page([task(2, code='error', completedAt='2026-10-20T11:00:00Z')], nested=True)),
            Response(task(91, kind='UserMailboxRestore'))]
        status, summary, destination, script, clients, _ = self.invoke(conf, replies)
        self.assertEqual(0, status)
        self.assertEqual('draft_saved', summary['mode'])
        self.assertFalse(summary['publishedToService'])
        self.assertEqual(5, summary['requests'])
        self.assertEqual(0o600, destination.stat().st_mode & 0o777)
        result = settings.private_json(destination)
        self.assertEqual('failed', result['backup']['workloads'][0]['lastAttemptStatus'])
        self.assertEqual('success', result['backup']['workloads'][0]['lastRestoreTestResult'])
        self.assertEqual(['POST', 'GET', 'GET', 'GET', 'GET'], [call[0] for call in script.calls])
        self.assertEqual(client.TOKEN, script.calls[0][1])
        self.assertTrue(all(connection.closed for connection in script.connections))
        self.assertEqual([], script.responses)
        for marker in (SECRET, TOKEN, PRIVATE):
            self.assertNotIn(marker, destination.read_text())
        self.assertIsNone(clients[0].secret)
        self.assertIsNone(clients[0].token)

    def test_existing_output_survives_without_any_api_calls(self):
        status, summary, destination, script, clients, _ = self.invoke(existing=True)
        self.assertEqual(1, status)
        self.assertEqual('output_exists', summary['errorCode'])
        self.assertEqual({'existing': 'preserve'}, settings.private_json(destination))
        self.assertEqual([], script.calls)
        self.assertEqual([], clients)

    def test_authentication_error_is_sanitized_and_secret_is_cleared(self):
        for status_code in (401, 403, 429, 503):
            status, summary, destination, script, clients, _ = self.invoke(responses=[Response(status=status_code, raw=(SECRET + TOKEN + PRIVATE).encode())])
            self.assertEqual(1, status)
            self.assertEqual('http_' + str(status_code), summary['errorCode'])
            self.assertFalse(destination.exists())
            self.assertEqual(1, len(script.calls))
            self.assertIsNone(clients[0].secret)
            self.assertIsNone(clients[0].token)

    def test_network_exception_text_is_not_logged_and_partial_snapshot_is_not_saved(self):
        replies = [Response(token_response()), Response(resource()), TimeoutError(SECRET + TOKEN + PRIVATE)]
        status, summary, destination, script, clients, _ = self.invoke(responses=replies)
        self.assertEqual(1, status)
        self.assertEqual('transport_or_validation', summary['errorCode'])
        self.assertFalse(destination.exists())
        self.assertEqual(3, len(script.calls))
        self.assertIsNone(clients[0].token)

    def test_keyboard_interrupt_is_sanitized_and_does_not_save_draft(self):
        status, summary, destination, script, clients, _ = self.invoke(responses=[KeyboardInterrupt(SECRET)])
        self.assertEqual(1, status)
        self.assertEqual('transport_or_validation', summary['errorCode'])
        self.assertFalse(destination.exists())
        self.assertTrue(script.connections[0].closed)
        self.assertIsNone(clients[0].secret)

    def test_pagination_failure_does_not_write_partial_export(self):
        replies = [Response(token_response()), Response(resource()), Response(page([task()], 'repeat')),
                   Response(page([task(2)], 'repeat'))]
        status, summary, destination, script, _, _ = self.invoke(responses=replies)
        self.assertEqual(1, status)
        self.assertEqual('invalid_or_repeated_cursor', summary['errorCode'])
        self.assertFalse(destination.exists())
        self.assertEqual(4, len(script.calls))

    def test_one_foreign_workload_discards_entire_collection(self):
        conf = config()
        second = deepcopy(conf['workloads'][0])
        second.update({'id': 'second', 'resourceId': OTHER})
        conf['workloads'].append(second)
        replies = [Response(token_response()), Response(resource()), Response(page([task()])),
                   Response({**resource(conf, 1), 'tenant_id': OTHER})]
        status, summary, destination, script, _, _ = self.invoke(conf, replies)
        self.assertEqual(1, status)
        self.assertEqual('tenant_scope_mismatch', summary['errorCode'])
        self.assertFalse(destination.exists())
        self.assertEqual(4, len(script.calls))

    def test_secret_reflection_in_mapped_id_prevents_persistence(self):
        for marker in (SECRET, TOKEN):
            conf = config()
            conf['workloads'][0]['id'] = marker
            with self.subTest(marker='secret' if marker == SECRET else 'token'):
                status, summary, destination, _, _, _ = self.invoke(conf, [Response(token_response()), Response(resource()), Response(page([task()]))])
                self.assertEqual(1, status)
                self.assertEqual('secret_reflection', summary['errorCode'])
                self.assertFalse(destination.exists())


class CredentialInputTests(OfflineCase):
    def run_input(self, answers=None, terminal=True):
        destination = self.directory / 'credentials.json'
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(save_credentials, 'DESTINATION', destination), patch.object(sys, 'argv', ['save_credentials.py']), \
                patch.object(sys, 'stdin', Mock(isatty=Mock(return_value=terminal))), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors), \
                patch.object(errors, 'isatty', return_value=terminal), \
                patch.object(save_credentials.getpass, 'getpass', side_effect=answers or []) as prompt:
            status = save_credentials.main()
        self.assertNotIn(SECRET, output.getvalue() + errors.getvalue())
        return status, destination, prompt

    def test_existing_synthetic_credentials_use_hidden_input_and_private_file(self):
        status, destination, prompt = self.run_input([CREDENTIALS['clientId'], SECRET])
        self.assertEqual(0, status)
        self.assertEqual(CREDENTIALS, settings.private_json(destination))
        self.assertEqual(0o600, destination.stat().st_mode & 0o777)
        self.assertEqual(2, prompt.call_count)

    def test_noninteractive_existing_or_invalid_input_cannot_replace_credentials(self):
        status, destination, prompt = self.run_input(terminal=False)
        self.assertEqual(1, status)
        self.assertFalse(destination.exists())
        prompt.assert_not_called()
        settings.save_new(destination, {'existing': 'preserve'})
        status, destination, prompt = self.run_input([CREDENTIALS['clientId'], SECRET])
        self.assertEqual(1, status)
        prompt.assert_not_called()
        self.assertEqual({'existing': 'preserve'}, settings.private_json(destination))

    def test_invalid_or_interrupted_hidden_input_saves_nothing(self):
        for answers in ([CREDENTIALS['clientId'], 'invalid\nsecret'], ['invalid-client-id'], [KeyboardInterrupt()]):
            with self.subTest(answers=repr(answers)):
                status, destination, _ = self.run_input(answers)
                self.assertEqual(1, status)
                self.assertFalse(destination.exists())
