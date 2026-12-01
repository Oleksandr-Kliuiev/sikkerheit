"""Candidate12 preservation guards; no Docker, SSH, production services or credentials."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('report_delivery_remote', ROOT / 'tools/pilot/report_delivery_release_remote.py')
remote = importlib.util.module_from_spec(spec)
spec.loader.exec_module(remote)
spec2 = importlib.util.spec_from_file_location('report_delivery_local', ROOT / 'tools/pilot/report_delivery_release.py')
local = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(local)


class ReportDeliveryReleaseTests(unittest.TestCase):
    def state(self):
        return {'env': ['Jobs__Enabled=true'], 'mounts': [['config', '/config', False]],
                'jobs': 'true', 'scheduler': 'true', 'migrate': 'false',
                'neighbors': {'/other': {'id': 'same', 'status': 'running'}},
                'protectedHashes': {'config': 'same'},
                'networks': [{'Id': 'net', 'Containers': {
                    'old-app': {'Name': remote.APP}, 'foreign': {'Name': 'other', 'IPv4Address': 'unchanged'}}}],
                'migrations': [{'name': f'{i:04d}', 'sha256': str(i)} for i in range(10)]}

    def test_baseline_and_scope_are_exact(self):
        self.assertEqual('sha256:432e254854f9258561eb2bae795ad2d259e5f2e26951777cdf9bb68f76fe8732', remote.OLD)
        self.assertEqual(remote.OLD, local.BASE_ID)
        self.assertEqual(18, len(local.OVERLAY))
        self.assertEqual(18, len(set(local.OVERLAY)))
        self.assertFalse(any('/Agent/' in p or '/Migrations/' in p or p.endswith('lock.json') for p in local.OVERLAY))
        self.assertNotIn('src/Portal/src/App.tsx', local.OVERLAY)
        self.assertNotIn('src/Portal/src/pages/organization/PasswordAuditTab.tsx', local.OVERLAY)

    def test_only_own_network_endpoint_can_change(self):
        before = self.state()
        after = copy.deepcopy(before)
        after['networks'][0]['Containers'].pop('old-app')
        after['networks'][0]['Containers']['new-app'] = {'Name': remote.APP}
        remote.preserve(before, after)
        after['networks'][0]['Containers']['foreign']['IPv4Address'] = 'changed'
        with self.assertRaises(RuntimeError):
            remote.preserve(before, after)

    def test_each_protected_scope_field_refuses_drift(self):
        before = self.state()
        for key in ('env', 'mounts', 'jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes'):
            with self.subTest(key=key):
                after = copy.deepcopy(before)
                after[key] = None
                with self.assertRaises(RuntimeError):
                    remote.preserve(before, after)

    def test_schema_is_not_expanded_and_old_migration_hashes_do_not_change(self):
        before = self.state()
        for change in ('add', 'hash'):
            after = copy.deepcopy(before)
            if change == 'add':
                after['migrations'].append({'name': '0011', 'sha256': 'new'})
            else:
                after['migrations'][0]['sha256'] = 'changed'
            with self.assertRaises(RuntimeError):
                remote.preserve(before, after)

    def test_static_files_are_checked_by_exact_relative_name_and_hash(self):
        value = type('Result', (), {'stdout': b'abc  /app/wwwroot/index.html\ndef  /app/wwwroot/assets/app.js\n'})()
        with patch.object(remote, 'run', return_value=value):
            self.assertEqual({'index.html': 'abc', 'assets/app.js': 'def'}, remote.portal_files())


if __name__ == '__main__':
    unittest.main()
