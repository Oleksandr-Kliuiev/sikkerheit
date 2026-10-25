import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import b2_inventory_setup as setup


class SetupDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.auth = {'accountId': 'account', 'authorizationToken': 'TOKEN-NOT-FOR-LOGS', 'apiInfo': {'storageApi': {
            'apiUrl': 'https://api003.backblazeb2.com', 's3ApiUrl': 'https://s3.eu-central-003.backblazeb2.com',
            'allowed': {'capabilities': ['writeKeys', 'shareFiles']}}}}
        self.bucket = {'bucketId': setup.BUCKET_ID, 'bucketName': setup.BUCKET, 'bucketType': 'allPrivate',
                       'lifecycleRules': [], 'fileLockConfiguration': {'isClientAuthorizedToRead': True,
                           'value': {'isFileLockEnabled': True, 'defaultRetention': {'mode': None}}},
                       'defaultServerSideEncryption': {'isClientAuthorizedToRead': True,
                           'value': {'algorithm': 'AES256', 'mode': 'SSE-B2'}}}

    def test_diagnosis_uses_only_two_read_operations_never_creates_and_never_returns_secrets(self):
        progress = {}
        with patch.object(setup.b2, 'request', side_effect=[self.auth, {'buckets': [self.bucket]}]) as request, \
                patch.object(setup, 'create_key') as create:
            result = setup.diagnose('owner', 'MASTER-SECRET', progress)
        self.assertEqual([call.args[1] for call in request.call_args_list], ['b2_authorize_account', 'b2_list_buckets'])
        self.assertEqual(request.call_args_list[1].args[3]['bucketId'], setup.BUCKET_ID)
        create.assert_not_called()
        self.assertTrue(result['diagnosticReadSucceeded'])
        self.assertTrue(result['ownerCanCreateKeys'])
        self.assertNotIn('MASTER-SECRET', json.dumps(result))
        self.assertNotIn('TOKEN-NOT-FOR-LOGS', json.dumps(result))

    def test_http_authorization_failure_records_exact_stage_and_safe_status(self):
        progress = {}
        error = setup.b2.PreflightFailure('response_invalid')
        error.http_status, error.operation = 401, 'b2_authorize_account'
        with patch.object(setup.b2, 'request', side_effect=error):
            with self.assertRaises(setup.b2.PreflightFailure): setup.diagnose('owner', 'secret', progress)
        report = {**progress, **setup.safe_failure(error)}
        self.assertEqual(report['stage'], 'owner_authorization')
        self.assertEqual(report['httpStatus'], 401)

    def test_safe_report_describes_lifecycle_shape_without_leaking_prefixes_or_unknown_values(self):
        self.bucket['lifecycleRules'] = [{'fileNamePrefix': 'PRIVATE-PREFIX', 'daysFromHidingToDeleting': 1,
                                         'unexpected': 'SECRET'}]
        with patch.object(setup.b2, 'request', side_effect=[self.auth, {'buckets': [self.bucket]}]):
            result = setup.diagnose('owner', 'secret', {})
        self.assertFalse(result['lifecycleMatchesEmptyList'])
        summary = result['lifecycleRulesSummary'][0]
        self.assertTrue(summary['deletesHiddenVersions'])
        self.assertTrue(summary['hasUnknownFields'])
        self.assertNotIn('PRIVATE-PREFIX', json.dumps(result))
        self.assertNotIn('SECRET', json.dumps(result))

    def test_non_eu_endpoint_and_foreign_bucket_do_not_trigger_any_creation(self):
        for endpoint in ('https://s3.us-west-001.backblazeb2.com', 'https://api.evil.test'):
            auth = copy.deepcopy(self.auth)
            auth['apiInfo']['storageApi']['s3ApiUrl'] = endpoint
            with patch.object(setup.b2, 'request', return_value=auth) as request, patch.object(setup, 'create_key') as create:
                with self.assertRaises(ValueError): setup.diagnose('owner', 'secret', {})
                self.assertEqual(request.call_count, 1)
                create.assert_not_called()
        with patch.object(setup.b2, 'request', side_effect=[self.auth, {'buckets': [{**self.bucket, 'bucketId': 'foreign'}]}]):
            self.assertFalse(setup.diagnose('owner', 'secret', {})['diagnosticReadSucceeded'])

    def test_saved_reports_are_private_do_not_replace_empty_credentials_and_never_qualify_production(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / 'private'
            root.mkdir(mode=0o700)
            reserved = root / 'credentials.json'
            reserved.touch(mode=0o600)
            first = setup.save_diagnostic({'stage': 'owner_authorization'}, root)
            second = setup.save_diagnostic({'stage': 'bucket_inventory'}, root)
            self.assertNotEqual(first, second)
            self.assertEqual(reserved.stat().st_size, 0)
            for path in (first, second):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                value = json.loads(path.read_text())
                self.assertFalse(value['productionReady'])
                self.assertFalse(value['keyCreationRetried'])

    def test_cli_diagnose_cannot_enter_creation_branch_and_suppresses_untrusted_errors(self):
        with patch.object(sys, 'argv', ['setup', '--diagnose']), patch.object(sys.stdin, 'isatty', return_value=True), \
                patch.object(setup.getpass, 'getpass', return_value='MASTER-SECRET'), \
                patch.object(setup, 'diagnose', side_effect=ValueError('PRIVATE-RESPONSE')), \
                patch.object(setup, 'apply') as apply, patch.object(setup, 'save_diagnostic', return_value=Path('/safe/report.json')) as save, \
                patch('builtins.input') as confirm, patch('sys.stdout', new_callable=io.StringIO) as output, \
                patch('sys.stderr', new_callable=io.StringIO) as error:
            self.assertEqual(setup.main(), 1)
        apply.assert_not_called()
        confirm.assert_not_called()
        self.assertNotIn('PRIVATE-RESPONSE', output.getvalue() + error.getvalue())
        self.assertNotIn('MASTER-SECRET', json.dumps(save.call_args.args[0]))

    def test_missing_field_diagnostics_allow_only_known_schema_names(self):
        self.assertEqual(setup.safe_failure(KeyError('storageApi'))['missingField'], 'storageApi')
        self.assertNotIn('missingField', setup.safe_failure(KeyError('MASTER-SECRET')))

    def test_create_rejection_preserves_safe_http_status_without_reading_error_body(self):
        connection = MagicMock()
        response = connection.getresponse.return_value
        response.status = 400
        with patch.object(setup.http.client, 'HTTPSConnection', return_value=connection):
            with self.assertRaises(setup.b2.PreflightFailure) as error:
                setup.create_key('api003.backblazeb2.com', 'MASTER-TOKEN', 'account')
        value = setup.safe_failure(error.exception)
        self.assertEqual(value['errorCode'], 'key_create_rejected')
        self.assertEqual(value['httpStatus'], 400)
        self.assertEqual(value['operation'], 'b2_create_key')
        response.read.assert_not_called()
        self.assertNotIn('MASTER-TOKEN', json.dumps(value))


if __name__ == '__main__':
    unittest.main()
