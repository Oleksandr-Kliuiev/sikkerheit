"""Hourly default release gates, including the shared preservation and rollback rules."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


REMOTE = module('hourly_remote', ROOT / 'hourly_check_in_release_remote.py')
LOCAL = module('hourly_local', ROOT / 'hourly_check_in_release.py')
SHARED = module('shared_release_tests', Path(__file__).with_name('test_portal_ux_release.py'))
SHARED.REMOTE = REMOTE
SHARED.STATE = REMOTE.state


class HourlyCheckInReleaseTests(SHARED.PortalUxReleaseTests):
    def test_probe_staging_keeps_evidence_private_and_executable_readable(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            original = folder / 'PolicyDefaultsProbe.dll'
            original.write_bytes(b'checker')
            original.chmod(0o600)
            identity = {'artifacts': {original.name: REMOTE.state.sha(original)}}
            with patch.object(REMOTE, 'HERE', folder):
                REMOTE.stage_probe(identity)
            public = folder / 'probe-runtime'
            try:
                self.assertEqual(public.stat().st_mode & 0o777, 0o555)
                self.assertEqual((public / original.name).stat().st_mode & 0o777, 0o444)
                self.assertEqual(original.stat().st_mode & 0o777, 0o600)
            finally:
                public.chmod(0o700)

    def test_probe_allows_only_the_check_in_default(self):
        before = {'checkInIntervalHours': 4, 'scanIntervalHours': 24, 'scanJitterMinutes': 10,
                  'defaultPolicyHashExceptCheckIn': 'same-policy', 'openApiHashExceptCheckInDefault': 'same-api',
                  'methodBodiesHash': 'same-code', 'validationErrors': 0,
                  'resources': {'Sikkerheit.Contracts.openapi.json': 'old-api', 'other': 'same'}}
        after = copy.deepcopy(before)
        after['checkInIntervalHours'] = 1
        after['resources']['Sikkerheit.Contracts.openapi.json'] = 'new-api'
        LOCAL.compare_probes(before, after)
        for key, value in [('scanIntervalHours', 1), ('scanJitterMinutes', 0), ('methodBodiesHash', 'different'),
                           ('defaultPolicyHashExceptCheckIn', 'different'), ('validationErrors', 1)]:
            changed = copy.deepcopy(after)
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                LOCAL.compare_probes(before, changed)
        after['resources']['other'] = 'changed'
        with self.assertRaisesRegex(RuntimeError, 'resources'):
            LOCAL.compare_probes(before, after)

    def test_remote_probe_refuses_a_different_default_or_image(self):
        identity = {'imageId': 'expected-image', 'defaultProbe': {'checkInIntervalHours': 1, 'scanIntervalHours': 24}}
        with patch.object(REMOTE.state, 'run', return_value=json.dumps(identity['defaultProbe']).encode()) as run:
            REMOTE.verify_default_image(identity)
            args = run.call_args.args[0]
            self.assertIn('expected-image', args)
            self.assertIn('--network=none', args)
            self.assertIn('--read-only', args)
        with patch.object(REMOTE.state, 'run', return_value=b'{"checkInIntervalHours":4,"scanIntervalHours":24}'):
            with self.assertRaisesRegex(RuntimeError, 'differs'):
                REMOTE.verify_default_image(identity)


if __name__ == '__main__':
    unittest.main()
