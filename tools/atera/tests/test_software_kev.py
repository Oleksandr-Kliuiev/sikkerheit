import copy
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
spec = importlib.util.spec_from_file_location('software_kev', Path(__file__).parents[1] / 'software_kev.py')
kev = importlib.util.module_from_spec(spec); spec.loader.exec_module(kev)


def document():
    return {'title': 'Synthetic KEV fixture', 'catalogVersion': '2026.10.29', 'dateReleased': '2026-10-29T18:00:00Z',
        'count': 1, 'vulnerabilities': [{'cveID': 'CVE-2026-12345', 'vendorProject': 'Vendor', 'product': 'Browser',
            'vulnerabilityName': 'Synthetic only', 'dateAdded': '2026-10-29', 'dueDate': '2026-11-19',
            'shortDescription': 'RAW-TEXT-CANARY', 'requiredAction': 'Apply vendor guidance',
            'knownRansomwareCampaignUse': 'Unknown', 'forensicTriage': 'No', 'cwes': ['CWE-79']}]}


def catalog(identifier='CVE-2026-12345'):
    return {'revision': 'original', 'publishedAt': '2026-10-29T12:00:00Z', 'products': [{'name': 'Browser',
        'publisher': 'Vendor', 'architecture': 'x64', 'latestVersion': '2.0', 'cpe': None, 'advisoriesComplete': True,
        'advisories': [{'id': identifier, 'exactVersion': None, 'startIncluding': '1.0', 'startExcluding': None,
            'endIncluding': None, 'endExcluding': '2.0'}]}]}


class SoftwareKevTests(unittest.TestCase):
    def snapshot(self, body=None):
        return kev.normalize(json.dumps(body or document()).encode(), '2026-10-30T08:00:00Z')

    def test_only_minimized_exact_cve_facts_leave_the_snapshot_reader(self):
        value = self.snapshot()
        self.assertEqual('unknown', value['entries'][0]['ransomwareCampaignUse'])
        self.assertNotIn('RAW-TEXT-CANARY', json.dumps(value))
        self.assertNotIn('requiredAction', json.dumps(value)); self.assertNotIn('dueDate', json.dumps(value))

    def test_duplicate_cves_counts_dates_and_enum_drift_are_rejected(self):
        for field, value in [('count', True), ('count', 2), ('catalogVersion', '2026.02.31'),
                             ('dateReleased', '2026-11-01T18:00:00Z')]:
            body = document(); body[field] = value
            with self.subTest(field=field), self.assertRaises(kev.KevFailure): self.snapshot(body)
        for field, value in [('dateAdded', '2026-10-31'), ('knownRansomwareCampaignUse', 'No'),
                             ('forensicTriage', 'Maybe'), ('cveID', 'not-a-CVE'), ('cwes', ['CWE-x'])]:
            body = document(); body['vulnerabilities'][0][field] = value
            with self.subTest(field=field), self.assertRaises(kev.KevFailure): self.snapshot(body)
        body = document(); body['vulnerabilities'] *= 2; body['count'] = 2
        with self.assertRaisesRegex(kev.KevFailure, 'duplicate'): self.snapshot(body)

    def test_duplicate_json_properties_nonfinite_and_unbounded_input_are_rejected(self):
        for raw in (b'{"count":1,"count":2}', b'{"a":NaN}', b'x' * (kev.LIMIT + 1)):
            with self.assertRaises(kev.KevFailure): kev.decode(raw)

    def test_old_optional_fields_remain_unknown_without_becoming_false(self):
        body = document(); body['vulnerabilities'][0].pop('knownRansomwareCampaignUse'); body['vulnerabilities'][0].pop('forensicTriage')
        self.assertEqual('unknown', self.snapshot(body)['entries'][0]['forensicTriage'])

    def test_enrichment_keeps_reviewed_versions_and_only_joins_exact_cve_ids(self):
        original = catalog(); before = copy.deepcopy(original)
        with patch('software_kev.http.client.HTTPSConnection') as network:
            value = kev.enrich(original, self.snapshot()); network.assert_not_called()
        self.assertEqual(before, original); self.assertEqual(before['products'], value['products'])
        self.assertEqual(before['publishedAt'], value['publishedAt']); self.assertNotEqual(before['revision'], value['revision'])
        self.assertEqual(1, len(value['kev']['entries']))
        self.assertEqual([], kev.enrich(catalog('CVE-2026-54321'), self.snapshot())['kev']['entries'])

    def test_snapshot_replacement_and_explicit_rollback_are_repeatable_without_mutating_versions(self):
        old = self.snapshot(); body = document(); body['catalogVersion'] = '2026.10.30'; body['dateReleased'] = '2026-10-30T07:00:00Z'
        new = self.snapshot(body); first = kev.enrich(catalog(), old); updated = kev.enrich(first, new)
        self.assertNotEqual(first['revision'], updated['revision']); self.assertEqual(first, kev.enrich(updated, old))

    def test_cache_verifies_raw_bytes_and_metadata_and_never_silently_refreshes_old_dates(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp); raw = json.dumps(document()).encode(); saved = self.snapshot()
            (path/'raw.json').write_bytes(raw); (path/'snapshot.json').write_text(json.dumps(saved))
            value = kev.load(path, datetime(2026, 11, 30, tzinfo=timezone.utc))
            self.assertEqual('2026-10-30T08:00:00Z', value['retrievedAt'])
            (path/'raw.json').write_bytes(raw + b' ')
            with self.assertRaisesRegex(kev.KevFailure, 'integrity'): kev.load(path)

    def test_malformed_enrichment_and_duplicate_matches_are_rejected(self):
        value = {k: v for k, v in self.snapshot().items() if k != 'schemaVersion'}
        for field, bad in [('sourceUrl', 'https://attacker.test'), ('sha256', 'unknown'), ('entries', value['entries'] * 2)]:
            with self.subTest(field=field), self.assertRaises(kev.KevFailure): kev.validate_enrichment(value | {field: bad})

    def newer(self, mutate):
        body = document(); body['catalogVersion'] = '2026.10.30'; body['dateReleased'] = '2026-10-30T07:00:00Z'
        mutate(body); body['count'] = len(body['vulnerabilities'])
        return self.snapshot(body)

    def test_check_reports_added_removed_changed_cves_without_modifying_snapshots(self):
        old = self.snapshot(); before = copy.deepcopy(old)
        def mutate(body):
            body['vulnerabilities'][0]['knownRansomwareCampaignUse'] = 'Known'
            extra = copy.deepcopy(body['vulnerabilities'][0]); extra['cveID'] = 'CVE-2026-99999'
            body['vulnerabilities'].append(extra)
        new = self.newer(mutate); now = datetime(2026, 10, 31, tzinfo=timezone.utc)
        with patch('software_kev.http.client.HTTPSConnection') as network:
            report = kev.compare(old, new, now); network.assert_not_called()
        self.assertTrue(report['changed']); self.assertEqual(['CVE-2026-99999'], report['addedCves'])
        self.assertEqual([], report['removedCves']); self.assertEqual(['CVE-2026-12345'], report['changedCves'])
        self.assertFalse(report['stale']); self.assertFalse(report['olderThanPrevious']); self.assertEqual(before, old)
        removed = kev.compare(new, old, now); self.assertEqual(['CVE-2026-99999'], removed['removedCves'])
        self.assertTrue(removed['olderThanPrevious'])

    def test_check_flags_an_unchanged_or_stale_catalog_and_rejects_an_unbounded_age_window(self):
        old = self.snapshot(); late = datetime(2026, 12, 1, tzinfo=timezone.utc)
        report = kev.compare(old, old, late)
        self.assertFalse(report['changed']); self.assertTrue(report['stale']); self.assertEqual([], report['addedCves'])
        for bad in (0, 366, True, '14'):
            with self.subTest(value=bad), self.assertRaises(kev.KevFailure): kev.compare(old, old, late, bad)

    def test_check_command_saves_only_a_new_candidate_and_never_publishes_policy(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); previous = root / 'previous'; previous.mkdir()
            (previous/'raw.json').write_bytes(json.dumps(document()).encode()); (previous/'snapshot.json').write_text(json.dumps(self.snapshot()))
            fetched = self.newer(lambda body: None)
            with patch.object(kev, 'fetch', return_value=fetched) as download, \
                    patch.object(sys, 'argv', ['software_kev.py', 'check', '--directory', str(root/'new'), '--previous', str(previous)]), \
                    patch('builtins.print') as output:
                kev.main()
            download.assert_called_once_with(root / 'new')
            printed = json.loads(output.call_args.args[0])
            self.assertTrue(printed['snapshotSaved']); self.assertFalse(printed['policyPublished'])
            self.assertEqual('2026.10.30', printed['catalogVersion'])

    def test_public_fetch_refuses_redirect_and_does_not_write_a_cache(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(kev.http.client, 'HTTPSConnection') as factory:
            factory.return_value.getresponse.return_value.status = 302
            path = Path(temp)/'new'
            with self.assertRaisesRegex(kev.KevFailure, 'http_302'): kev.fetch(path)
            self.assertFalse(path.exists()); self.assertEqual('www.cisa.gov', factory.call_args.args[0])
            factory.return_value.close.assert_called_once()


if __name__ == '__main__': unittest.main()
