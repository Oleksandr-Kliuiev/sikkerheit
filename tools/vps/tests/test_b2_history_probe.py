from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock
from xml.sax.saxutils import escape

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import b2_history_probe as probe
import b2_lab_s3 as s3


class FakeS3:
    def __init__(self, *, conditional=True, deletion_denied=True, prefix_denied=True, recover_fails=False):
        self.config = probe.lab.PREFIX + 'config'
        self.versions = {'original-config': b'original encrypted config'}
        self.current = {self.config: 'original-config'}
        self.conditional, self.deletion_denied, self.prefix_denied = conditional, deletion_denied, prefix_denied
        self.recover_fails = recover_fails
        self.calls = []
        self.last_response = {}

    def request(self, method, key='', query=None, body=b'', headers=None, **kwargs):
        query = query or {}
        self.calls.append((method, key))
        if 'versions' in query:
            data = ('<Result><IsTruncated>false</IsTruncated><Version><Key>' + escape(self.config)
                    + '</Key><VersionId>original-config</VersionId><IsLatest>true</IsLatest><Size>'
                    + str(len(self.versions['original-config'])) + '</Size></Version></Result>').encode()
            return 200, {}, data
        if method == 'PUT':
            if not key.startswith(probe.lab.PREFIX) and self.prefix_denied: return 403, {}, b''
            if headers and key in self.current and self.conditional == 'unsupported':
                self.last_response = {'method': 'PUT', 'httpStatus': 501, 'errorCode': 'NotImplemented'}
                return 501, {}, b''
            if headers and key in self.current and self.conditional: return 412, {}, b''
            version = 'version-' + str(len(self.versions))
            self.versions[version] = body
            self.current[key] = version
            return 200, {'x-amz-version-id': version}, b''
        if method == 'DELETE':
            if 'versionId' in query:
                if self.deletion_denied: return 403, {}, b''
                self.versions.pop(query['versionId'], None)
            else:
                self.current.pop(key, None)
            return 204, {}, b''
        if method == 'GET':
            if self.recover_fails and key == self.config and key not in self.current and 'versionId' in query:
                raise TimeoutError('untrusted response with secret')
            version = query.get('versionId') or self.current.get(key)
            return (200, {}, self.versions[version]) if version in self.versions else (404, {}, b'')
        raise AssertionError('Unexpected request')


class HistorySafetyTests(unittest.TestCase):
    def run_probe(self, fake):
        with tempfile.TemporaryDirectory() as temporary, patch.object(probe, 'private_json', return_value={
                'bucket': probe.lab.setup.BUCKET, 'prefix': probe.lab.PREFIX,
                'endpoint': 'https://s3.eu-central-003.backblazeb2.com', 'keyId': 'test', 'applicationKey': 'secret'}), \
                patch.object(probe.b2, 'request', return_value={}), patch.object(probe.lab, 'verify_child'), \
                patch.object(probe, 'Client', return_value=fake):
            return probe.probe(Path('unused'), Path(temporary).resolve() / 'new')

    def test_history_recovery_repairs_live_config_and_does_not_qualify_independent_recovery(self):
        fake = FakeS3()
        result = self.run_probe(fake)
        self.assertTrue(result['storageHistoryChecksPassed'])
        self.assertFalse(result['independentRecoveryVerified'])
        self.assertFalse(result['resticQualified'])
        self.assertEqual(fake.versions[fake.current[fake.config]], b'original encrypted config')

    def test_conditional_support_is_reported_separately_from_backup_history(self):
        result = self.run_probe(FakeS3(conditional=False))
        self.assertTrue(result['storageHistoryChecksPassed'])
        self.assertFalse(result['checks']['conditionalCreateRejectedDuplicate'])
        self.assertEqual(result['conditionalDuplicateHttpStatus'], 200)

    def test_real_b2_unsupported_conditional_header_does_not_mask_retained_history(self):
        result = self.run_probe(FakeS3(conditional='unsupported'))
        self.assertTrue(result['storageHistoryChecksPassed'])
        self.assertEqual(result['conditionalDuplicateHttpStatus'], 501)
        self.assertFalse(result['checks']['conditionalCreateRejectedDuplicate'])
        self.assertEqual(result['conditionalDuplicateResponse']['errorCode'], 'NotImplemented')

    def test_scope_or_version_delete_failure_stops_before_repository_corruption(self):
        for fake in (FakeS3(deletion_denied=False), FakeS3(prefix_denied=False)):
            with self.subTest(fake=fake):
                result = self.run_probe(fake)
                self.assertFalse(result['storageHistoryChecksPassed'])
                self.assertNotIn(('PUT', fake.config), fake.calls)

    def test_failed_historical_download_still_repairs_current_config(self):
        fake = FakeS3(recover_fails=True)
        result = self.run_probe(fake)
        self.assertFalse(result['storageHistoryChecksPassed'])
        self.assertTrue(result['checks']['liveConfigRepaired'])
        self.assertNotIn('untrusted', str(result))

    def test_path_traversal_foreign_prefix_and_truncated_version_pages_are_rejected(self):
        for key, truncated in [(probe.lab.PREFIX + '../escape', 'false'), ('foreign/config', 'false'),
                               (probe.lab.PREFIX + 'config', 'true')]:
            data = ('<R><IsTruncated>' + truncated + '</IsTruncated><Version><Key>' + escape(key)
                    + '</Key><VersionId>version</VersionId><IsLatest>true</IsLatest><Size>1</Size></Version></R>').encode()
            with self.subTest(key=key), self.assertRaises(ValueError): probe.current_versions(data)

    def test_xml_dtd_entities_utf16_and_oversized_input_are_rejected(self):
        for data in (b'<!DOCTYPE x><x/>', b'<!ENTITY x "x"><x/>', b'<\x00x\x00/\x00>', b'x' * (256 * 1024 + 1)):
            with self.subTest(length=len(data)), self.assertRaises(ValueError): s3.xml(data)

    def test_reserved_header_override_and_oversized_response_are_rejected_without_redirect(self):
        client = s3.Client('test-id', 'secret')
        with patch.object(s3.http.client, 'HTTPSConnection') as connection:
            with self.assertRaises(ValueError): client.request('GET', headers={'Host': 'evil.test'})
            connection.assert_not_called()
        connection = MagicMock()
        response = connection.getresponse.return_value
        response.status = 302
        response.read.return_value = b'x' * 11
        with patch.object(s3.http.client, 'HTTPSConnection', return_value=connection):
            with self.assertRaises(ValueError): client.request('GET', maximum=10)
        connection.close.assert_called_once()
        self.assertEqual(connection.request.call_count, 1)


if __name__ == '__main__': unittest.main()
