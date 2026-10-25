from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import aws_journal_denials as probe


class AwsDenialTests(unittest.TestCase):
    def test_only_access_denied_counts_and_success_never_counts_as_denial(self):
        for result, expected in [(SimpleNamespace(returncode=0, stderr=b''), False),
                                 (SimpleNamespace(returncode=254, stderr=b'(ExpiredToken)'), False),
                                 (SimpleNamespace(returncode=254, stderr=b'(AccessDenied)'), True)]:
            with patch.object(probe, 'session_environment', return_value={}), \
                    patch.object(probe.subprocess, 'run', return_value=result):
                if expected:
                    self.assertTrue(probe.s3(Path('/unused'), 'delete-object', denied=True)['denied'])
                else:
                    with self.assertRaises(probe.setup.SafeFailure):
                        probe.s3(Path('/unused'), 'delete-object', denied=True)

    def test_fixture_preserves_seventh_fractional_digit_and_rejects_foreign_data(self):
        record = {'CorrelationId': 'sikkerheit-synthetic-aws-probe',
                  'OccurredAt': '2026-10-19T07:00:01.1234567+00:00',
                  'Id': '12345678-1234-1234-1234-123456789abc'}
        receipt = {'bucket': probe.setup.BUCKET, 'record': record}
        with patch.object(probe, 'read_private', return_value=receipt):
            self.assertEqual(probe.fixture(), '20261019T0700011234567Z-12345678123412341234123456789abc.json')
        receipt['bucket'] = 'foreign'
        with patch.object(probe, 'read_private', return_value=receipt):
            with self.assertRaises(probe.setup.SafeFailure):
                probe.fixture()

    def test_head_403_is_a_denial_but_404_is_not(self):
        for status in [403, 404]:
            response = SimpleNamespace(returncode=254, stderr=f'({status})'.encode())
            with patch.object(probe, 'session_environment', return_value={}), \
                    patch.object(probe.subprocess, 'run', return_value=response):
                if status == 403:
                    self.assertEqual(probe.s3(Path('/unused'), 'head-object', denied=True)['code'], '403')
                else:
                    with self.assertRaises(probe.setup.SafeFailure):
                        probe.s3(Path('/unused'), 'head-object', denied=True)

    def test_expired_and_long_lived_credentials_never_reach_aws(self):
        for offset in [-1, 121]:
            value = {'Version': 1, 'AccessKeyId': 'ASIAexample', 'SessionToken': 'temporary',
                     'Expiration': (datetime.now(timezone.utc) + timedelta(minutes=offset)).isoformat()}
            with patch.object(probe, 'read_private', return_value=value), patch.object(probe.subprocess, 'run') as run:
                with self.assertRaises(probe.setup.SafeFailure):
                    probe.s3(Path('/unused'), 'head-object')
                run.assert_not_called()

    def test_role_for_lock_is_scoped_to_exact_version_and_short_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            key = '20261019T0700011234567Z-12345678123412341234123456789abc.json'
            descriptor = {'bucket': probe.setup.BUCKET, 'key': key, 'version': 'one-protected-version'}
            with patch.object(probe, 'LAB', lab), patch.object(probe, 'fixture', return_value=key), \
                    patch.object(probe, 'read_private', return_value=descriptor), \
                    patch.object(probe.setup, 'check_owner'), patch.object(probe.setup, 'aws'):
                result = probe.prepare_lock()
            plan = json.loads((lab / 'lock-verifier/plan.json').read_text())
            allow = plan['policy']['Statement'][0]
            self.assertEqual(allow['Action'], ['s3:GetObjectVersion', 's3:DeleteObjectVersion'])
            self.assertEqual(allow['Resource'], f'arn:aws:s3:::{probe.setup.BUCKET}/{key}')
            self.assertEqual(allow['Condition']['StringEquals'], {'s3:VersionId': descriptor['version']})
            self.assertLessEqual(datetime.fromisoformat(result['deadline']) - datetime.now(timezone.utc), timedelta(minutes=15))


if __name__ == '__main__':
    unittest.main()
