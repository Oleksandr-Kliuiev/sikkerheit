"""Offline allow-list checks for the Atera pilot release; no SSH or runtime changes."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('atera', ROOT / 'tools/pilot/atera_inventory_release_remote.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class AteraReleaseTests(unittest.TestCase):
    def test_exact_scope_and_existing_cutoff(self):
        self.assertEqual({x[1] for x in m.BINDINGS}, {894, 897, 898})
        self.assertEqual(m.ENV['AteraInventory__StopAt'], '2026-11-05T08:30:00+00:00')
        self.assertEqual(m.ENV['AteraInventory__IntervalMinutes'], '5')
        self.assertNotIn('AteraInventory__ApiKey', m.ENV)

    def test_config_adds_only_the_expected_private_readonly_mount_and_import_environment(self):
        before = {'services': {'app': {'image': 'old', 'environment': {'Jobs__Enabled': 'false'}, 'volumes': []}, 'migrate': {'image': 'old'}}}
        after = m.normalized(before, 'new', True)
        self.assertEqual(before['services']['app']['environment'], {'Jobs__Enabled': 'false'})
        self.assertEqual(after['services']['app']['environment'], {'Jobs__Enabled': 'false', **m.ENV})
        mount = after['services']['app']['volumes'][0]
        self.assertTrue(mount['read_only'])
        self.assertFalse(mount['bind']['create_host_path'])
        self.assertEqual(mount['target'], m.DEST)

    def test_operator_configuration_without_maintenance_profile_is_supported(self):
        config = {'services': {'app': {'image': 'old', 'environment': {}, 'volumes': []}, 'db': {'image': 'postgres'}}}
        after = m.normalized(config, 'new', True)
        self.assertNotIn('migrate', after['services'])
        self.assertEqual(after['services']['db'], config['services']['db'])
        self.assertEqual(after['services']['app']['image'], 'new')

    def test_preservation_rejects_protected_or_extra_environment_drift(self):
        before = {k: {} for k in ['jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes']}
        before.update(env=['Jobs__Enabled=false'], mounts=[], networks=[], migrations=[])
        after = copy.deepcopy(before)
        after['env'] += [k + '=' + v for k, v in m.ENV.items()]
        after['mounts'] = [[str(m.KEY), m.DEST, False]]
        migration = {'name': m.MIGRATION, 'sha256': 'synthetic'}
        after['migrations'] = [migration]
        m.preserve(before, after, migration)
        for field in ['protectedHashes', 'neighbors', 'env', 'mounts']:
            bad = copy.deepcopy(after)
            if isinstance(bad[field], dict): bad[field]['unexpected'] = 'changed'
            else: bad[field].append('unexpected')
            with self.assertRaises((AssertionError, ValueError)):
                m.preserve(before, bad, migration)


if __name__ == '__main__': unittest.main()
