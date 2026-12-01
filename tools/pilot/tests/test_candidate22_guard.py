import copy
import importlib.util
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / 'candidate22_guard.py'
spec = importlib.util.spec_from_file_location('candidate22_guard', path)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class Candidate22GuardTests(unittest.TestCase):
    def setUp(self):
        self.before = {'services': {'app': {'image': guard.OLD, 'environment': {'Jobs__Enabled': 'true'}},
                                    'migrate': {'image': guard.OLD}, 'db': {'image': 'postgres'}}}
        self.sql = {f'{n:04}_test.sql': f'sql-{n}'.encode() for n in range(1, 13)}
        self.sql['0013_finding_atera_link.sql'] = b'last migration'
        self.migrations = [{'name': name, 'sha256': hashlib.sha256(data).hexdigest()} for name, data in self.sql.items()]
        self.manifest = json.dumps({'files': [{'path': guard.MIGRATION_PREFIX + row['name'], 'sha256': row['sha256']} for row in self.migrations]}).encode()
        self.after = guard.proposed_config(self.before, guard.NEW)

    def verify(self, after=None, old=guard.OLD, new=guard.NEW, migrations=None):
        with patch.object(guard, 'BASE_MANIFEST_SHA256', hashlib.sha256(self.manifest).hexdigest()):
            guard.verify_transition(self.before, self.after if after is None else after, old, new,
                                    self.manifest, self.migrations, self.migrations if migrations is None else migrations, self.sql,
                                    {name: {'reference': self.before['services'][name]['image'], 'id': guard.OLD}
                                     for name in ('app', 'migrate')})

    def test_exact_reviewed_change_preserves_input_and_unrelated_services(self):
        original = copy.deepcopy(self.before)
        self.verify()
        self.assertEqual(self.before, original)
        self.assertEqual(self.after['services']['app']['environment'][guard.FLAG], 'false')
        self.assertEqual(self.after['services']['db'], self.before['services']['db'])

    def test_rejects_unreviewed_environment_or_other_service_changes(self):
        for mutate in (
            lambda x: x['services']['app']['environment'].__setitem__(guard.FLAG, 'true'),
            lambda x: x['services']['app']['environment'].__setitem__('Jobs__Enabled', 'false'),
            lambda x: x['services']['db'].__setitem__('image', 'other'),
            lambda x: x['services']['app'].__setitem__('volumes', ['/tmp:/app']),
        ):
            changed = copy.deepcopy(self.after); mutate(changed)
            with self.assertRaises(ValueError): self.verify(changed)

    def test_rejects_wrong_identity_or_migration_drift(self):
        for kwargs in ({'old': 'wrong'}, {'new': 'wrong'}, {'migrations': self.migrations[:-1]},
                       {'migrations': [*self.migrations[:-1], {'name': '0012', 'sha256': 'changed'}]}):
            with self.assertRaises(ValueError): self.verify(**kwargs)

    def test_accepts_tags_only_when_both_resolve_to_expected_image(self):
        self.before['services']['app']['image'] = 'local/app:current'
        self.before['services']['migrate']['image'] = 'local/migrate:current'
        self.after = guard.proposed_config(self.before, guard.NEW)
        self.verify()

    def test_rejects_unresolved_or_wrong_compose_images(self):
        resolved = {name: {'reference': self.before['services'][name]['image'], 'id': guard.OLD}
                    for name in ('app', 'migrate')}
        for bad in ({}, {'app': resolved['app']},
                    {**resolved, 'migrate': {'reference': guard.OLD, 'id': 'sha256:wrong'}},
                    {**resolved, 'app': {'reference': 'different-tag', 'id': guard.OLD}}):
            with patch.object(guard, 'BASE_MANIFEST_SHA256', hashlib.sha256(self.manifest).hexdigest()):
                with self.assertRaises(ValueError):
                    guard.verify_transition(self.before, self.after, guard.OLD, guard.NEW, self.manifest,
                                            self.migrations, self.migrations, self.sql, bad)

    def test_rejects_missing_services_or_non_normalized_environment(self):
        for value in ({'services': {'app': {}}},
                      {'services': {'app': {'environment': []}, 'migrate': {}}}):
            with self.assertRaises(ValueError): guard.proposed_config(value, guard.NEW)

    def test_migrations_require_exact_order_names_and_matching_sql_bytes(self):
        files = {f'{n:04}_test.sql': f'sql-{n}'.encode() for n in range(1, 13)}
        files['0013_finding_atera_link.sql'] = b'last migration'
        expected = [{'name': name, 'sha256': hashlib.sha256(data).hexdigest()} for name, data in files.items()]
        guard.verify_migration_files(expected, files)
        changed = dict(files); changed[expected[0]['name']] = b'tampered'
        with self.assertRaises(ValueError): guard.verify_migration_files(expected, changed)
        for bad in (expected[::-1], expected[:-1], [*expected[:-1], {**expected[-1], 'name': '../secret.sql'}]):
            with self.assertRaises(ValueError): guard.verify_migration_files(bad, files)
        with self.assertRaises(ValueError): guard.verify_migration_files(expected, {**files, 'extra.sql': b'extra'})

    def test_untrusted_manifest_cannot_define_expected_migrations(self):
        with self.assertRaises(ValueError): guard.trusted_migrations(self.manifest)


if __name__ == '__main__': unittest.main()
