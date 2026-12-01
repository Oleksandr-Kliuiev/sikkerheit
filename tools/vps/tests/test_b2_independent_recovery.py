import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import b2_recovery_bundle as bundle
import b2_recovery_setup as setup
import b2_recovery_offline as offline
from b2_restic_probe import PAYLOAD


class IndependentRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        checksum = patch.object(offline, 'RESTIC_SHA256', hashlib.sha256(b'SYNTHETIC-SECRET').hexdigest())
        checksum.start()
        self.addCleanup(checksum.stop)
        self.snapshots = ['a' * 64, 'b' * 64]
        self.files = {'config': b'config', **{'snapshots/' + s: s.encode() for s in self.snapshots}}
        self.manifest = {'format': 'sikkerheit-synthetic-recovery-v1', 'bucket': setup.setup.BUCKET,
            'prefix': setup.PREFIX, 'snapshots': self.snapshots, 'files': [
                {'relative': k, 'version': '4_z_version_' + str(i), 'size': len(v), 'sha256': hashlib.sha256(v).hexdigest()}
                for i, (k, v) in enumerate(self.files.items())]}
        self.manifest_path = self.root / 'manifest.json'
        self.manifest_path.write_text(json.dumps(self.manifest))

    def test_manifest_rejects_path_escape_duplicate_unbounded_and_wrong_snapshot_set(self):
        for key, val in [('relative', '../config'), ('relative', '/config'), ('size', 2**30),
                         ('sha256', 'no'), ('version', '../version')]:
            candidate = copy.deepcopy(self.manifest)
            candidate['files'][0][key] = val
            with self.subTest(key=key, val=val), self.assertRaises(ValueError): bundle.validate(candidate)
        candidate = copy.deepcopy(self.manifest)
        candidate['files'].append(candidate['files'][0])
        with self.assertRaises(ValueError): bundle.validate(candidate)
        candidate = copy.deepcopy(self.manifest)
        candidate['snapshots'][0] = 'c' * 64
        with self.assertRaises(ValueError): bundle.validate(candidate)

    def test_reader_rejects_writer_master_or_wrong_prefix(self):
        auth = {'apiInfo': {'storageApi': {'apiUrl': 'https://api003.backblazeb2.com',
            's3ApiUrl': 'https://s3.eu-central-003.backblazeb2.com', 'allowed': {
                'capabilities': setup.CAPABILITIES,
                'buckets': [{'id': setup.setup.BUCKET_ID, 'name': setup.setup.BUCKET}], 'namePrefix': setup.PREFIX}}}}
        setup.verify_child(auth)
        for caps in ([*setup.CAPABILITIES, 'writeFiles'], [*setup.CAPABILITIES, 'writeKeys'], [*setup.CAPABILITIES, 'shareFiles']):
            candidate = copy.deepcopy(auth)
            candidate['apiInfo']['storageApi']['allowed']['capabilities'] = caps
            with self.assertRaises(ValueError): setup.verify_child(candidate)
        auth['apiInfo']['storageApi']['allowed']['namePrefix'] = None
        with self.assertRaises(ValueError): setup.verify_child(auth)

    def test_create_requests_only_exact_read_scope_and_ttl(self):
        connection = MagicMock()
        connection.getresponse.return_value.status = 200
        connection.getresponse.return_value.read.return_value = b'{}'
        with patch.object(setup.http.client, 'HTTPSConnection', return_value=connection):
            setup.create('api003.backblazeb2.com', 'NOT-LOGGED', 'owner')
        request = json.loads(connection.request.call_args.args[2])
        self.assertEqual(set(request['capabilities']), {'listBuckets', 'listFiles', 'readFiles'})
        self.assertEqual(request['namePrefix'], setup.PREFIX)
        self.assertEqual(request['validDurationInSeconds'], 86400)
        self.assertEqual(request['bucketIds'], [setup.setup.BUCKET_ID])

    def test_download_only_pinned_get_and_no_production_qualification(self):
        client = MagicMock()
        client.request.side_effect = [(200, {}, content) for content in self.files.values()]
        target = self.root / 'download'
        with patch.object(bundle, 'client_for', return_value=client):
            result = bundle.download('private', self.manifest_path, target)
        self.assertTrue(result['downloadVerified'])
        self.assertTrue(result['recoveryReadOnlyKeyVerified'])
        self.assertFalse(result['independentRecoveryVerified'])
        for call in client.request.call_args_list:
            self.assertEqual(call.args[0], 'GET')
            self.assertIn('versionId', call.args[2])
        self.assertEqual((target / 'repository/config').stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError): bundle.download('private', self.manifest_path, target)

    def test_wrong_version_body_stops_and_records_partial_failure(self):
        client = MagicMock()
        client.request.return_value = (200, {}, b'WRONG-PRIVATE-CONTENT')
        target = self.root / 'download'
        with patch.object(bundle, 'client_for', return_value=client), self.assertRaises(ValueError):
            bundle.download('private', self.manifest_path, target)
        report = (target / 'download-result.json').read_text()
        self.assertNotIn('WRONG-PRIVATE-CONTENT', report)
        self.assertFalse(json.loads(report)['downloadVerified'])
        self.assertEqual(client.request.call_count, 1)

    def offline_fixture(self):
        material = self.root / 'material'
        material.mkdir()
        (material / 'manifest.json').write_text(json.dumps(self.manifest))
        for name in ('password', 'restic-linux-amd64'):
            (material / name).write_text('SYNTHETIC-SECRET')
            (material / name).chmod(0o600)
        target = self.root / 'recovery'
        for relative, content in self.files.items(): bundle.write_private(target / 'repository' / relative, content)
        (target / 'download-result.json').write_text(json.dumps({'downloadVerified': True, 'recoveryReadOnlyKeyVerified': True}))
        return material, target

    def test_real_command_boundary_has_no_network_credentials_or_lock_bypass(self):
        material, target = self.offline_fixture()
        def command(args, **kwargs):
            output = b''
            if args[-1] == 'version': output = b'restic 0.19.1 compiled'
            if 'snapshots' in args: output = json.dumps([{'id': s} for s in self.snapshots]).encode()
            if 'restore' in args:
                index = self.snapshots.index(args[args.index('restore') + 1])
                path = target / 'offline-work' / ('restore-' + str(index + 1)) / 'fixture.txt'
                path.parent.mkdir()
                path.write_bytes(PAYLOAD + (b'second snapshot\n' if index else b''))
            self.assertIn('--network=none', args)
            self.assertIn('--pull=never', args)
            self.assertIn(offline.IMAGE, args)
            self.assertNotIn('--no-lock', args)
            self.assertNotIn('SYNTHETIC-SECRET', str(args))
            self.assertNotIn('credentials.json', str(args))
            return subprocess.CompletedProcess(args, 0, output, b'')
        with patch.object(offline.subprocess, 'run', side_effect=command): result = offline.verify(material, target)
        self.assertTrue(result['offlineResticPassed'])
        self.assertTrue(result['independentRecoveryVerified'])
        self.assertFalse(result['productionReady'])
        with self.assertRaises(ValueError): offline.verify(material, target)

    def test_failure_does_not_leak_raw_output(self):
        material, target = self.offline_fixture()
        with patch.object(offline.subprocess, 'run', return_value=subprocess.CompletedProcess([], 9, b'SECRET-OUT', b'SECRET-ERR')):
            result = offline.verify(material, target)
        self.assertFalse(result['independentRecoveryVerified'])
        self.assertNotIn('SECRET', json.dumps(result))
        self.assertEqual(len(result['steps']), 1)


if __name__ == '__main__': unittest.main()
