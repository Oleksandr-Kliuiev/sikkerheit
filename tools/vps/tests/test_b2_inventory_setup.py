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


class InventorySetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name).resolve() / 'private'
        self.auth = {'accountId': 'account', 'authorizationToken': 'OWNER-TOKEN', 'apiInfo': {'storageApi': {
            'apiUrl': 'https://api003.backblazeb2.com', 's3ApiUrl': 'https://s3.eu-central-003.backblazeb2.com',
            'allowed': {'capabilities': ['writeKeys']}}}}
        self.bucket = {'bucketId': setup.BUCKET_ID, 'bucketName': setup.BUCKET, 'bucketType': 'allPrivate',
                       'lifecycleRules': [], 'fileLockConfiguration': {'isClientAuthorizedToRead': True,
                           'value': {'isFileLockEnabled': True}},
                       'defaultServerSideEncryption': {'isClientAuthorizedToRead': True,
                           'value': {'algorithm': 'AES256', 'mode': 'SSE-B2'}}}
        self.key = {'applicationKeyId': 'child-id', 'applicationKey': 'CHILD-SECRET',
                    'bucketIds': [setup.BUCKET_ID], 'capabilities': setup.CAPABILITIES,
                    'namePrefix': None, 'expirationTimestamp': (1000 + setup.DURATION) * 1000}

    def test_plan_and_cancel_require_no_credentials_or_network(self):
        for args in [[], ['--apply']]:
            with self.subTest(args=args), patch.object(sys, 'argv', ['setup', *args]), \
                    patch.object(sys.stdin, 'isatty', return_value=True), patch('builtins.input', return_value='NO'), \
                    patch.object(setup.getpass, 'getpass') as secret, patch.object(setup, 'apply') as apply, \
                    patch('sys.stdout', new_callable=io.StringIO):
                setup.main()
                secret.assert_not_called()
                apply.assert_not_called()

    def test_create_request_has_fixed_bucket_no_sharing_and_explicit_expiry(self):
        connection = MagicMock()
        response = connection.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps(self.key).encode()
        with patch.object(setup.http.client, 'HTTPSConnection', return_value=connection):
            setup.create_key('api003.backblazeb2.com', 'OWNER-TOKEN', 'account')
        method, path, body, headers = connection.request.call_args.args
        self.assertEqual((method, path), ('POST', '/b2api/v4/b2_create_key'))
        payload = json.loads(body)
        self.assertEqual(payload['bucketIds'], [setup.BUCKET_ID])
        self.assertEqual(payload['validDurationInSeconds'], 86400)
        self.assertEqual(set(payload['capabilities']), set(setup.b2.READ_CAPABILITIES | {'readBucketLifecycleRules'}))
        self.assertNotIn('OWNER-TOKEN', body.decode())

    def test_wrong_account_unprotected_bucket_and_missing_owner_rights_never_create(self):
        for change in ({'bucketId': 'foreign'}, {'bucketType': 'allPublic'}, {'lifecycleRules': [{}]},
                       {'fileLockConfiguration': {}}, {'defaultServerSideEncryption': {}}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary, \
                    patch.object(setup.b2, 'request', side_effect=[self.auth, {'buckets': [{**self.bucket, **change}]}]), \
                    patch.object(setup, 'create_key') as create:
                with self.assertRaises(ValueError):
                    setup.apply('owner', 'OWNER-SECRET', Path(temporary).resolve() / 'private')
                create.assert_not_called()
        auth = copy.deepcopy(self.auth)
        auth['apiInfo']['storageApi']['allowed']['capabilities'] = []
        with patch.object(setup.b2, 'request', return_value=auth), patch.object(setup, 'create_key') as create:
            with self.assertRaises(setup.b2.PreflightFailure) as error: setup.apply('owner', 'secret', self.output)
            self.assertEqual(error.exception.code, 'owner_missing_write_keys')
            create.assert_not_called()
        self.assertFalse((self.output / 'credentials.json').exists())

    def test_existing_files_and_symlinked_destinations_are_never_overwritten(self):
        self.output.mkdir(mode=0o700)
        path = self.output / 'credentials.json'
        path.write_text('DO NOT OVERWRITE')
        with patch.object(setup.b2, 'request') as request:
            with self.assertRaises(FileExistsError): setup.apply('owner', 'secret', self.output)
            request.assert_not_called()
        self.assertEqual(path.read_text(), 'DO NOT OVERWRITE')
        link = self.output.parent / 'link'
        link.symlink_to(self.output, target_is_directory=True)
        with self.assertRaises(ValueError): setup.apply('owner', 'secret', link)

    def test_success_stores_only_child_in_private_files_and_runs_strict_preflight(self):
        with patch.object(setup.b2, 'request', side_effect=[self.auth, {'buckets': [self.bucket]}]), \
                patch.object(setup, 'create_key', return_value=self.key), patch.object(setup.time, 'time', return_value=1000), \
                patch.object(setup.b2, 'inventory', return_value={'inventoryPassed': True, 'productionReady': False}) as inventory:
            self.assertTrue(setup.apply('owner', 'OWNER-SECRET', self.output)['inventoryPassed'])
        inventory.assert_called_once_with('child-id', 'CHILD-SECRET', setup.BUCKET)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        for path in self.output.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('OWNER-', path.read_text())
        self.assertNotIn('CHILD-SECRET', (self.output / 'inventory.json').read_text())

    def test_broader_returned_key_or_missing_expiry_never_proceeds_to_inventory(self):
        for change in ({'capabilities': [*setup.CAPABILITIES, 'shareFiles']}, {'expirationTimestamp': None},
                       {'expirationTimestamp': 1000}, {'bucketIds': ['foreign']}, {'namePrefix': 'other/'}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary, \
                    patch.object(setup.b2, 'request', side_effect=[self.auth, {'buckets': [self.bucket]}]), \
                    patch.object(setup, 'create_key', return_value={**self.key, **change}), \
                    patch.object(setup.time, 'time', return_value=1000), patch.object(setup.b2, 'inventory') as inventory:
                with self.assertRaises(ValueError): setup.apply('owner', 'secret', Path(temporary).resolve() / 'private')
                inventory.assert_not_called()

    def test_uncertain_create_is_not_retried_and_blocks_accidental_repeat(self):
        with patch.object(setup.b2, 'request', side_effect=[self.auth, {'buckets': [self.bucket]}]), \
                patch.object(setup, 'create_key', side_effect=TimeoutError('SECRET')) as create:
            with self.assertRaises(TimeoutError): setup.apply('owner', 'secret', self.output)
            self.assertEqual(create.call_count, 1)
        with patch.object(setup.b2, 'request') as request:
            with self.assertRaises(FileExistsError): setup.apply('owner', 'secret', self.output)
            request.assert_not_called()


if __name__ == '__main__':
    unittest.main()
