import importlib.util
from pathlib import Path
import unittest
from datetime import datetime, timezone


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parents[1] / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


dns, backup = module('mail_dns'), module('backup_import')
ORG = '11111111-1111-4111-8111-111111111111'


class SourceTests(unittest.TestCase):
    def test_spf_requires_explicit_strict_root_policy(self):
        self.assertEqual('pass', dns.spf('example.invalid', lambda *_: ['v=spf1 ip4:192.0.2.1 -all']))
        self.assertEqual('fail', dns.spf('example.invalid', lambda *_: ['v=spf1 +all']))
        self.assertEqual('unknown', dns.spf('example.invalid', lambda *_: ['v=spf1 mx -all']))

    def test_spf_loops_and_lookup_limits_fail(self):
        self.assertEqual('fail', dns.spf('example.invalid', lambda *_: ['v=spf1 include:example.invalid -all']))
        terms = ' '.join('include:a%d.invalid' % n for n in range(11))
        self.assertEqual('fail', dns.spf('root.invalid', lambda name, _: ['v=spf1 ' + terms + ' -all'] if name == 'root.invalid' else ['v=spf1 ip4:192.0.2.1 -all']))

    def test_dmarc_requires_single_enforcing_full_scope_record(self):
        for record, expected in [('v=DMARC1; p=reject', 'pass'), ('v=DMARC1; p=none', 'fail'),
                                 ('v=DMARC1; p=reject; pct=10', 'fail'), ('v=DMARC1; p=none; p=reject', 'unknown')]:
            self.assertEqual(expected, dns.dmarc('example.invalid', lambda *_: [record]))

    def test_dkim_unknown_configuration_or_invalid_public_key_never_passes(self):
        self.assertEqual('unknown', dns.dkim({'dkimEnabled': None}, lambda *_: []))
        self.assertEqual('fail', dns.dkim({'dkimEnabled': False}, lambda *_: []))
        self.assertFalse(dns.rsa_key(b'a' * 300))

    def export(self):
        return {'schemaVersion': 'backup-evidence-v1', 'organizationId': ORG, 'provider': 'synthetic',
                'observedAt': '2026-10-20T10:00:00Z', 'complete': True, 'workloads': [
                    {'id': 'workload-1', 'lastSuccessAt': '2026-10-20T09:00:00Z', 'lastAttemptAt': '2026-10-20T09:00:00Z',
                     'lastAttemptStatus': 'success', 'retentionDays': None, 'immutable': None,
                     'lastRestoreTestAt': None, 'lastRestoreTestResult': 'unknown'}]}

    def test_backup_preserves_unknowns_and_does_not_create_restore_proof(self):
        result = backup.normalize(self.export(), ORG, datetime(2026, 10, 20, 12, tzinfo=timezone.utc))
        self.assertIsNone(result['backup']['workloads'][0]['lastRestoreTestAt'])
        self.assertIsNone(result['backup']['workloads'][0]['immutable'])

    def test_backup_rejects_cross_org_future_or_extra_secret_fields(self):
        row = self.export()
        with self.assertRaises(ValueError):
            backup.normalize(row, '22222222-2222-4222-8222-222222222222')
        row['workloads'][0]['lastSuccessAt'] = '2099-01-01T00:00:00Z'
        with self.assertRaises(ValueError):
            backup.normalize(row, ORG)
        row = self.export()
        row['workloads'][0]['password'] = 'must-not-enter-evidence'
        with self.assertRaises(ValueError):
            backup.normalize(row, ORG)


if __name__ == '__main__':
    unittest.main()
