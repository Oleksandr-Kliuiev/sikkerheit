"""Release guard negatives; no cloud, credentials or Docker."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools/pilot' / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class MonthlyReleaseTests(unittest.TestCase):
    def test_caption_rollback_targets_a_monthly_aware_image_and_preserves_schema(self):
        remote = module('monthly_caption_release_remote').m
        local = module('monthly_caption_release').r
        self.assertEqual('sha256:0dba656acdf3ef197f71be46f44957cf9000c618744447bea7840a6f1bc18faa', remote.r.OLD)
        self.assertEqual(local.BASE_ID, remote.r.OLD)
        self.assertFalse(remote.REQUIRE_ZERO_MONTHLY)
        self.assertFalse(remote.NEW_MIGRATION)
        before = {k: [] for k in ('env', 'mounts', 'jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes', 'networks')}
        before['migrations'] = [{'name': '0011'}]
        remote.preservation(before, before, {'name': '0011'})
        with self.assertRaises(AssertionError):
            remote.preservation(before, {**before, 'migrations': []}, {'name': '0011'})

    def test_exact_base_and_only_one_additive_migration(self):
        local = module('monthly_report_release').release
        remote = module('monthly_report_release_remote')
        self.assertEqual(local.BASE_ID, remote.r.OLD)
        self.assertEqual('0011_monthly_report.sql', local.MIGRATION)
        self.assertEqual(['src/Sikkerheit.Host/Data/Migrations/0011_monthly_report.sql'],
                         [p for p in local.OVERLAY if '/Migrations/' in p])
        self.assertFalse(any(p.endswith('lock.json') or '/M365/' in p or p.endswith(('/Rules.cs', '/SavedFacts.cs', '/Texts.cs'))
                             for p in local.OVERLAY))

    def test_old_binary_rollback_refuses_monthly_rows_before_touching_app_or_operator(self):
        remote = module('monthly_report_release_remote')
        with patch.object(remote.r, 'columns', return_value={'report': ['kind']}), \
             patch.object(remote.r, 'query', return_value={'n': 1}), \
             patch.object(remote.r, 'save'), patch.object(remote.r, 'restore_operator') as restore, \
             patch.object(remote.r, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'monthly reports exist'):
                remote.rollback()
            restore.assert_not_called()
            run.assert_not_called()

    def test_preservation_refuses_unexpected_schema_neighbors_or_security_files(self):
        remote = module('monthly_report_release_remote')
        fields = ('env', 'mounts', 'jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes')
        before = {k: [] for k in fields}
        before.update(networks=[], migrations=[{'name': '0010'}])
        migration = {'name': '0011'}
        after = {**before, 'migrations': before['migrations'] + [migration]}
        remote.preservation(before, after, migration)
        for field in (*fields, 'migrations'):
            with self.subTest(field=field), self.assertRaises(AssertionError):
                remote.preservation(before, {**after, field: ['changed']}, migration)

    def test_baseline_refuses_configuration_or_cutoff_drift(self):
        remote = module('monthly_report_release_remote')
        with patch.object(remote.r, 'query', return_value={'version': 4, 'configuration': {}}):
            with self.assertRaises(AssertionError):
                remote.baseline()
        digest = type('Digest', (), {'hexdigest': lambda _: remote.POLICY_HASH})()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'context.json').write_text(json.dumps({'stopAt': '2026-11-06T08:30:00+00:00'}))
            with patch.object(remote.r, 'OPERATOR', path), \
                 patch.object(remote.r, 'query', return_value={'version': 4, 'configuration': {}}), \
                 patch.object(remote.r.hashlib, 'sha256', return_value=digest):
                with self.assertRaises(AssertionError):
                    remote.baseline()


if __name__ == '__main__':
    unittest.main()
