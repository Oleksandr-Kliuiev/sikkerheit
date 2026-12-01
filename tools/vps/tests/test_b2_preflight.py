import copy
import io
import json
import socket
import ssl
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import b2_preflight as b2


class B2BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.auth = {'accountId': 'account', 'authorizationToken': 'TOKEN-MUST-NOT-LEAK', 'apiInfo': {'storageApi': {
            'apiUrl': 'https://api003.backblazeb2.com', 's3ApiUrl': 'https://s3.eu-central-003.backblazeb2.com',
            'allowed': {'buckets': [{'id': 'bucket-id', 'name': 'sikkerheit-test-backup'}],
                        'capabilities': sorted(b2.READ_CAPABILITIES), 'namePrefix': None}}}}
        self.bucket = {'bucketId': 'bucket-id', 'bucketName': 'sikkerheit-test-backup', 'bucketType': 'allPrivate',
                       'defaultServerSideEncryption': {'isClientAuthorizedToRead': True,
                           'value': {'algorithm': 'AES256', 'mode': 'SSE-B2'}}, 'lifecycleRules': [],
                       'fileLockConfiguration': {'isClientAuthorizedToRead': True,
                           'value': {'isFileLockEnabled': True, 'defaultRetention': {'mode': None, 'period': None}}}}

    def test_safe_inventory_is_never_mistaken_for_journal_or_restic_qualification(self):
        result = b2.assess(self.auth, {'buckets': [self.bucket]}, 'sikkerheit-test-backup')
        self.assertTrue(result['inventoryPassed'])
        for field in ('productionReady', 'journalQualified', 'resticQualified'):
            self.assertFalse(result[field])
        self.assertNotIn('TOKEN-MUST-NOT-LEAK', json.dumps(result))

    def test_us_endpoints_redirect_targets_and_credentials_in_urls_are_rejected(self):
        for url, kind in [('http://api003.backblazeb2.com', 'native'),
                          ('https://api003.backblazeb2.com.evil.test', 'native'),
                          ('https://user:password@api003.backblazeb2.com', 'native'),
                          ('https://api003.backblazeb2.com:443', 'native'),
                          ('https://api003.backblazeb2.com/path', 'native'),
                          ('https://s3.us-west-001.backblazeb2.com', 's3')]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                b2.endpoint(url, kind)

    def test_broad_or_mutating_keys_never_proceed_to_bucket_inventory(self):
        for change in ({'buckets': None}, {'buckets': [{'id': 'foreign', 'name': 'foreign'}]},
                       {'namePrefix': 'restricted/'}, {'capabilities': sorted(b2.READ_CAPABILITIES | {'deleteFiles'})},
                       {'capabilities': sorted(b2.READ_CAPABILITIES | {'shareFiles'})},
                       {'capabilities': sorted(b2.READ_CAPABILITIES | {'listAllBucketNames'})},
                       {'capabilities': sorted(b2.READ_CAPABILITIES | {'writeFiles'})},
                       {'capabilities': sorted(b2.READ_CAPABILITIES - {'readBucketRetentions'})}):
            auth = copy.deepcopy(self.auth)
            auth['apiInfo']['storageApi']['allowed'].update(change)
            with self.subTest(change=change), patch.object(b2, 'request', return_value=auth) as request:
                with self.assertRaises(ValueError):
                    b2.inventory('key-id', 'secret', 'sikkerheit-test-backup')
                self.assertEqual(request.call_count, 1)

    def test_public_bucket_invisible_encryption_and_expiring_history_fail_closed(self):
        for change in ({'bucketType': 'allPublic'}, {'defaultServerSideEncryption': {'isClientAuthorizedToRead': False}},
                       {'lifecycleRules': [{'daysFromHidingToDeleting': 1}]}, {'lifecycleRules': None},
                       {'fileLockConfiguration': {'isClientAuthorizedToRead': True, 'value': {'isFileLockEnabled': False}}},
                       {'fileLockConfiguration': {'isClientAuthorizedToRead': False}}):
            with self.subTest(change=change):
                result = b2.assess(self.auth, {'buckets': [{**self.bucket, **change}]}, 'sikkerheit-test-backup')
                self.assertFalse(result['inventoryPassed'])

    def test_console_read_only_key_is_allowed_only_within_the_existing_bucket_boundary(self):
        self.auth['apiInfo']['storageApi']['allowed']['capabilities'] = sorted(b2.ALLOWED_READ_CAPABILITIES)
        result = b2.assess(self.auth, {'buckets': [self.bucket]}, 'sikkerheit-test-backup')
        self.assertTrue(result['inventoryPassed'])
        self.assertFalse(result['resticQualified'])

    def test_inventory_uses_only_two_read_operations_and_never_emits_tokens(self):
        with patch.object(b2, 'request', side_effect=[self.auth, {'buckets': [self.bucket]}]) as request:
            result = b2.inventory('id', 'secret', 'sikkerheit-test-backup')
        self.assertEqual([c.args[1] for c in request.call_args_list], ['b2_authorize_account', 'b2_list_buckets'])
        self.assertNotIn('TOKEN-MUST-NOT-LEAK', json.dumps(result))

    def test_error_responses_redirects_and_oversized_bodies_are_not_followed_or_printed(self):
        for status, body in [(302, b'TOKEN-MUST-NOT-LEAK'), (403, b'secret'), (200, b'x' * (b2.MAX_RESPONSE + 1))]:
            connection = MagicMock()
            response = connection.getresponse.return_value
            response.status = status
            response.read.return_value = body
            with patch.object(b2.http.client, 'HTTPSConnection', return_value=connection):
                with self.assertRaises(ValueError) as raised:
                    b2.request('api.backblazeb2.com', 'b2_authorize_account', 'secret')
            self.assertNotIn('secret', str(raised.exception))
            self.assertNotIn('TOKEN-MUST-NOT-LEAK', str(raised.exception))
            connection.close.assert_called_once()

    def test_command_failure_redacts_untrusted_provider_exception(self):
        with patch.object(sys, 'argv', ['b2_preflight.py', '--bucket', 'sikkerheit-test-backup']), \
                patch.object(sys.stdin, 'isatty', return_value=True), patch.object(b2.getpass, 'getpass', return_value='secret'), \
                patch.object(b2, 'inventory', side_effect=ValueError('TOKEN-MUST-NOT-LEAK')), \
                patch('sys.stderr', new_callable=io.StringIO) as error, patch('sys.stdout', new_callable=io.StringIO) as output:
            self.assertEqual(b2.main(), 1)
        self.assertNotIn('TOKEN-MUST-NOT-LEAK', error.getvalue())
        self.assertEqual(json.loads(output.getvalue())['errorCode'], 'response_invalid')

    def test_actual_console_read_only_key_returns_specific_sharing_error(self):
        self.auth['apiInfo']['storageApi']['allowed']['capabilities'] = sorted(b2.ALLOWED_READ_CAPABILITIES | {'shareFiles'})
        with patch.object(b2, 'request', return_value=self.auth) as request:
            with self.assertRaises(b2.PreflightFailure) as error:
                b2.inventory('id', 'secret', 'sikkerheit-test-backup')
        self.assertEqual(error.exception.code, 'key_grants_sharing')
        self.assertEqual(request.call_count, 1)

    def test_http_failure_exposes_only_operation_and_status(self):
        connection = MagicMock()
        connection.getresponse.return_value.status = 401
        with patch.object(b2.http.client, 'HTTPSConnection', return_value=connection):
            with self.assertRaises(b2.PreflightFailure) as error:
                b2.request('api.backblazeb2.com', 'b2_authorize_account', 'secret')
        report = b2.failure_report(error.exception.code, error.exception.http_status, error.exception.operation)
        self.assertEqual(report['httpStatus'], 401)
        self.assertEqual(report['operation'], 'b2_authorize_account')
        connection.getresponse.return_value.read.assert_not_called()
        self.assertNotIn('secret', json.dumps(report))

    def test_network_failure_codes_are_distinct_and_never_echo_exception_text(self):
        for failure, code in [(socket.gaierror('SECRET'), 'dns_failed'),
                              (ssl.SSLCertVerificationError('SECRET'), 'tls_failed'),
                              (TimeoutError('SECRET'), 'network_timeout'), (ConnectionError('SECRET'), 'network_failed')]:
            with self.subTest(code=code), patch.object(sys, 'argv', ['b2_preflight.py', '--bucket', 'sikkerheit-test-backup']), \
                    patch.object(sys.stdin, 'isatty', return_value=True), patch.object(b2.getpass, 'getpass', return_value='secret'), \
                    patch.object(b2, 'inventory', side_effect=failure), patch('sys.stdout', new_callable=io.StringIO) as output, \
                    patch('sys.stderr', new_callable=io.StringIO) as error:
                self.assertEqual(b2.main(), 1)
                self.assertEqual(json.loads(output.getvalue())['errorCode'], code)
                self.assertNotIn('SECRET', output.getvalue() + error.getvalue())


if __name__ == '__main__':
    unittest.main()
