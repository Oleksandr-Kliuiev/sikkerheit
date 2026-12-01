import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import aws_temporary_access as access


class TemporaryAccessTests(unittest.TestCase):
    def test_default_is_offline_and_does_not_create_access(self):
        with patch.object(sys, 'argv', ['setup']), patch.object(access, 'aws') as aws, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(access.main(), 0)
        aws.assert_not_called()
        self.assertFalse(json.loads(output.getvalue())['permanentKeysCreated'])

    def test_trust_and_each_allow_expire_and_only_one_bucket_is_granted(self):
        deadline = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        trust, policies = access.policies(deadline)
        statement = trust['Statement'][0]
        self.assertEqual(statement['Principal'], {'AWS': access.OWNER})
        self.assertEqual(statement['Action'], 'sts:AssumeRole')
        self.assertEqual(statement['Condition']['DateLessThan']['aws:CurrentTime'], deadline)
        for policy in policies.values():
            for statement in policy['Statement']:
                if statement['Effect'] != 'Allow':
                    continue
                self.assertEqual(statement['Condition']['DateLessThan']['aws:CurrentTime'], deadline)
                self.assertTrue(statement['Resource'].startswith(f'arn:aws:s3:::{access.BUCKET}'))
                self.assertFalse(any('Delete' in action or 'iam:' in action for action in statement['Action']))

    def test_foreign_or_non_owner_identity_stops_before_iam(self):
        for identity in [{'Account': 'other'}, {'Account': access.ACCOUNT, 'Arn': 'arn:aws:iam::x:user/admin'}]:
            with tempfile.TemporaryDirectory() as directory, \
                    patch.object(access, 'aws', return_value=identity) as aws:
                with self.assertRaises(access.SafeFailure):
                    access.apply(Path(directory) / 'access')
                self.assertEqual(aws.call_count, 1)

    def test_existing_or_partial_output_never_repeats_mutations(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(access, 'aws') as aws:
            with self.assertRaises(FileExistsError):
                access.apply(Path(directory))
            aws.assert_not_called()

    def test_sensitive_subprocess_errors_are_suppressed(self):
        with patch.object(sys, 'argv', ['setup', '--apply']), \
                patch.object(access, 'apply', side_effect=RuntimeError('SECRET TOKEN raw body')), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(access.main(), 1)
        self.assertNotIn('SECRET', output.getvalue())
        self.assertFalse(json.loads(output.getvalue())['automaticRetryAllowed'])

    def test_private_file_is_exclusive_and_owner_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'session.json'
            access.private_write(path, {'temporary': True})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                access.private_write(path, {'overwrite': True})

    def test_ambient_credentials_and_endpoint_overrides_do_not_leak_into_bootstrap(self):
        with patch.dict(os.environ, {'AWS_ACCESS_KEY_ID': 'ambient', 'AWS_ENDPOINT_URL': 'https://wrong'}):
            env = access.environment()
        self.assertNotIn('AWS_ACCESS_KEY_ID', env)
        self.assertNotIn('AWS_ENDPOINT_URL', env)
        self.assertEqual(env['AWS_MAX_ATTEMPTS'], '1')

    def test_global_iam_endpoint_uses_us_east_1_signing_region(self):
        with patch.object(access.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'{}')) as run:
            access.aws('iam', 'get-role', '--role-name', 'example')
        command = run.call_args.args[0]
        self.assertEqual(command[command.index('--region') + 1], 'us-east-1')

    def test_ambiguous_create_is_not_repeated_on_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            deadline = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            trust, scoped = access.policies(deadline)
            access.private_write(output / 'plan.json', {'account': access.ACCOUNT, 'bucket': access.BUCKET,
                'deadline': deadline, 'roles': {'writer': 'SikkerheitJournalTest-writer-0123456789'},
                'trust': trust, 'policies': scoped})
            access.private_write(output / 'writer-create-attempt.json', {})
            with patch.object(access, 'check_owner'), patch.object(access, 'aws') as aws:
                with self.assertRaisesRegex(access.SafeFailure, 'ambiguous_create'):
                    access.resume(output)
                aws.assert_not_called()


if __name__ == '__main__':
    unittest.main()
