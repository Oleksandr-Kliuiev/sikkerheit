"""Release isolation checks; no network, Docker or credentials."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('link_release', ROOT / 'tools/pilot/atera_link_release_remote.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class LinkReleaseTests(unittest.TestCase):
    def test_config_changes_images_only_and_handles_absent_maintenance_service(self):
        for services in ({'app': {'image': 'old', 'environment': {'AteraTickets__Enabled': 'false'}}},
                         {'app': {'image': 'old'}, 'migrate': {'image': 'old'}, 'db': {'image': 'postgres'}}):
            value = {'services': services}
            original = copy.deepcopy(value)
            result = m.normalized(value, 'candidate')
            self.assertEqual(value, original)
            self.assertEqual(result['services']['app']['image'], 'candidate')
            if 'db' in services: self.assertEqual(result['services']['db'], services['db'])
            if 'environment' in services['app']:
                self.assertEqual(result['services']['app']['environment'], services['app']['environment'])

    def test_only_three_nullable_finding_columns_are_added(self):
        old = {'finding': ['organization_id', 'id'], 'report': ['id', 'snapshot'], 'observation': ['id', 'evidence']}
        new = m.shape(old)
        self.assertEqual(new['report'], old['report'])
        self.assertEqual(new['observation'], old['observation'])
        self.assertEqual(new.keys(), old.keys())
        self.assertEqual(len(new['finding']), len(old['finding']) + 3)
        with self.assertRaises(AssertionError): m.shape(new)

    def test_preservation_rejects_config_secret_neighbor_or_migration_drift(self):
        before = {k: {} for k in ('jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes')}
        before.update(env=['AteraTickets__Enabled=false'], mounts=[], networks=[], migrations=[{'name': 'old'}])
        migration = {'name': m.MIGRATION}
        after = copy.deepcopy(before); after['migrations'].append(migration)
        m.preserve(before, after, migration)
        for field in ('env', 'mounts', 'jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes', 'migrations'):
            bad = copy.deepcopy(after)
            if isinstance(bad[field], dict): bad[field]['drift'] = 'changed'
            else: bad[field].append('drift')
            with self.assertRaises(AssertionError, msg=field): m.preserve(before, bad, migration)

    def test_rollback_refuses_to_hide_new_links(self):
        with patch.object(m.r, 'columns', return_value={'finding': m.FIELDS}), \
                patch.object(m.r, 'query', return_value={'n': 1}), patch.object(m.r, 'run') as run:
            with self.assertRaises(AssertionError): m.rollback()
            run.assert_not_called()


if __name__ == '__main__': unittest.main()
