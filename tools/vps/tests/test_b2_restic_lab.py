import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import b2_restic_lab_setup as lab
import b2_restic_probe as probe


class ResticLabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.value = {'keyId': 'child-id', 'applicationKey': 'CHILD-SECRET', 'bucket': lab.setup.BUCKET,
                      'prefix': lab.PREFIX, 'endpoint': 'https://s3.eu-central-003.backblazeb2.com'}
        self.credential = self.root / 'credentials.json'
        self.credential.write_text(json.dumps(self.value))
        self.credential.chmod(0o600)
        self.auth = {'apiInfo': {'storageApi': {'apiUrl': 'https://api003.backblazeb2.com',
            's3ApiUrl': self.value['endpoint'], 'allowed': {'capabilities': lab.CAPABILITIES,
                'buckets': [{'id': lab.setup.BUCKET_ID, 'name': lab.setup.BUCKET}], 'namePrefix': lab.PREFIX}}}}

    def test_key_plan_and_cancel_never_request_master_or_make_api_calls(self):
        for args in ([], ['--apply']):
            with self.subTest(args=args), patch.object(sys, 'argv', ['setup', *args]), \
                    patch.object(sys.stdin, 'isatty', return_value=True), patch('builtins.input', return_value='NO'), \
                    patch.object(lab.getpass, 'getpass') as secret, patch.object(lab, 'apply') as apply, \
                    patch('sys.stdout', new_callable=io.StringIO):
                lab.main()
            secret.assert_not_called()
            apply.assert_not_called()

    def test_writer_key_request_cannot_grant_version_deletion_sharing_or_other_prefixes(self):
        connection = MagicMock()
        connection.getresponse.return_value.status = 200
        connection.getresponse.return_value.read.return_value = b'{}'
        with patch.object(lab.http.client, 'HTTPSConnection', return_value=connection):
            lab.create('api003.backblazeb2.com', 'MASTER-TOKEN', 'account')
        method, path, body, headers = connection.request.call_args.args
        value = json.loads(body)
        self.assertEqual((method, path), ('POST', '/b2api/v4/b2_create_key'))
        self.assertEqual(value['bucketIds'], [lab.setup.BUCKET_ID])
        self.assertEqual(value['namePrefix'], lab.PREFIX)
        self.assertEqual(set(value['capabilities']), {'listBuckets', 'listFiles', 'readFiles', 'writeFiles'})
        self.assertEqual(value['validDurationInSeconds'], 86400)
        self.assertNotIn('MASTER-TOKEN', body.decode())

    def test_broader_scope_or_destructive_capabilities_are_rejected(self):
        for change in ({'capabilities': [*lab.CAPABILITIES, 'deleteFiles']},
                       {'capabilities': [*lab.CAPABILITIES, 'shareFiles']}, {'namePrefix': None},
                       {'buckets': [{'id': 'foreign', 'name': 'foreign'}]}):
            auth = json.loads(json.dumps(self.auth))
            auth['apiInfo']['storageApi']['allowed'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError): lab.verify_child(auth)

    def test_owner_or_bucket_not_verified_prevents_key_creation(self):
        with patch.object(lab.setup, 'diagnose', return_value={'ownerCanCreateKeys': False}), \
                patch.object(lab, 'create') as create:
            with self.assertRaises(ValueError): lab.apply('owner', 'secret', self.root / 'new')
        create.assert_not_called()

    def test_probe_rejects_public_credentials_existing_root_and_unexpected_repository(self):
        self.credential.chmod(0o644)
        with self.assertRaises(ValueError): probe.probe(self.credential, self.root / 'new', 'restic')
        self.credential.chmod(0o600)
        with self.assertRaises(ValueError): probe.probe(self.credential, self.root, 'restic')
        with self.assertRaises(ValueError): probe.environment({**self.value, 'prefix': 'production/'}, self.root)

    def test_inherited_aws_and_restic_credentials_cannot_override_test_boundary(self):
        with patch.dict(probe.os.environ, {'AWS_SESSION_TOKEN': 'OLD-TOKEN', 'RESTIC_PASSWORD': 'OLD-SECRET',
                                          'RESTIC_REPOSITORY': 'production'}):
            env = probe.environment(self.value, self.root)
        self.assertNotIn('AWS_SESSION_TOKEN', env)
        self.assertNotIn('RESTIC_PASSWORD', env)
        self.assertIn(lab.PREFIX.rstrip('/'), env['RESTIC_REPOSITORY'])
        self.assertNotIn('production', env['RESTIC_REPOSITORY'])

    def test_restic_failure_records_only_safe_phase_and_never_retries_or_disables_locking(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0 if 'version' in args else 12,
                b'restic 0.19.1 compiled with go\n' if 'version' in args else b'CHILD-SECRET', b'PRIVATE-ERROR')
        with patch.object(probe.b2, 'request', return_value=self.auth), patch.object(probe.subprocess, 'run', side_effect=run):
            result = probe.probe(self.credential, self.root / 'lab', 'restic')
        self.assertFalse(result['basicResticPassed'])
        self.assertEqual(result['phase'], 'init')
        self.assertEqual(len(calls), 2)
        self.assertNotIn('CHILD-SECRET', json.dumps(result))
        self.assertNotIn('PRIVATE-ERROR', json.dumps(result))
        self.assertFalse(any('--no-lock' in args for args in calls))

    def test_successful_two_snapshot_restore_still_does_not_qualify_production(self):
        payloads = {}
        def run(args, **kwargs):
            data = b''
            if 'version' in args: data = b'restic 0.19.1 compiled with go\n'
            if 'backup' in args:
                snapshot = ('a' if not payloads else 'b') * 64
                payloads[snapshot] = kwargs['input']
                data = json.dumps({'message_type': 'summary', 'snapshot_id': snapshot}).encode()
            if 'restore' in args:
                target = Path(args[args.index('--target') + 1])
                target.mkdir()
                (target / 'fixture.txt').write_bytes(payloads[args[args.index('restore') + 1]])
            return subprocess.CompletedProcess(args, 0, data, b'')
        with patch.object(probe.b2, 'request', return_value=self.auth), patch.object(probe.subprocess, 'run', side_effect=run) as command:
            result = probe.probe(self.credential, self.root / 'lab', 'restic')
        self.assertTrue(result['basicResticPassed'])
        self.assertTrue(result['locksReleased'])
        self.assertFalse(result['resticQualified'])
        self.assertFalse(result['productionReady'])
        for call in command.call_args_list:
            self.assertNotIn('CHILD-SECRET', ' '.join(call.args[0]))
            self.assertNotIn('--no-lock', call.args[0])


if __name__ == '__main__':
    unittest.main()
