import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('software_catalog', Path(__file__).parents[1] / 'software_catalog.py')
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)
CPE = 'cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*'
CRITERIA = CPE


class SoftwareCatalogTests(unittest.TestCase):
    def cve(self, **changes):
        row = {'vulnerable': True, 'criteria': CRITERIA, 'versionEndExcluding': '140.0'}
        row.update(changes)
        return {'id': 'CVE-2026-12345', 'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': [row]}]}]}

    def test_exact_cpe_mapping_is_required(self):
        row = {'name': 'Google Chrome', 'publisher': 'Google LLC', 'architecture': 'any', 'vendor': 'chrome', 'cpe': CPE}
        self.assertEqual(1, len(catalog.mappings([row])))
        with self.assertRaises(catalog.CatalogFailure):
            catalog.mappings([row | {'vendor': 'firefox'}])
        with self.assertRaises(catalog.CatalogFailure):
            catalog.mappings([row, row])

    def test_unconditional_numeric_range_is_normalized(self):
        rows, complete = catalog.advisory(self.cve(), CPE)
        self.assertTrue(complete)
        self.assertEqual('140.0', rows[0]['endExcluding'])
        self.assertIsNone(rows[0]['exactVersion'])

    def test_conditional_and_negated_rules_do_not_become_unconditional_cves(self):
        for change in ({'operator': 'AND'}, {'negate': True}):
            cve = self.cve()
            cve['configurations'][0]['nodes'][0].update(change)
            rows, complete = catalog.advisory(cve, CPE)
            self.assertEqual([], rows)
            self.assertFalse(complete)

    def test_edition_qualifiers_and_unknown_versions_are_not_guessed(self):
        for change in ({'criteria': CRITERIA.replace(':*:*:*:*:*:*:*:*', ':*:*:esr:*:*:*:*:*')},
                       {'versionEndExcluding': 'next-stable'}):
            rows, complete = catalog.advisory(self.cve(**change), CPE)
            self.assertEqual([], rows)
            self.assertFalse(complete)

    def test_unanalyzed_cve_is_not_evidence_of_no_vulnerabilities(self):
        rows, complete = catalog.advisory({'id': 'CVE-2026-12345'}, CPE)
        self.assertFalse(complete)
        self.assertEqual([], rows)

    def test_contradictory_bounds_and_malformed_children_remain_unknown(self):
        rows, complete = catalog.advisory(self.cve(versionStartIncluding='150.0'), CPE)
        self.assertEqual([], rows)
        self.assertFalse(complete)
        cve = self.cve()
        cve['configurations'][0]['nodes'] = None
        self.assertEqual(([], False), catalog.advisory(cve, CPE))

    def test_pagination_is_complete_only_after_every_page(self):
        calls = []
        def fetch(host, path):
            calls.append(path)
            return {'startIndex': len(calls) - 1, 'totalResults': 2,
                    'vulnerabilities': [{'cve': self.cve()}]}
        rows, complete = catalog.nvd_product(CPE, fetch, lambda _: None)
        self.assertTrue(complete)
        self.assertEqual(2, len(rows))
        self.assertIn('startIndex=1', calls[1])

    def test_malformed_page_is_rejected(self):
        with self.assertRaises(catalog.CatalogFailure):
            catalog.nvd_product(CPE, lambda *_: {'vulnerabilities': []}, lambda _: None)

    def test_official_vendor_parsers_do_not_take_preview_edge_or_firefox_esr(self):
        self.assertEqual('140.0', catalog.latest_version('chrome', {'versions': [{'version': '140.0'}]}))
        self.assertEqual('140.0', catalog.latest_version('firefox', {'LATEST_FIREFOX_VERSION': '140.0', 'FIREFOX_ESR': '999.0'}))
        self.assertEqual('140.0', catalog.latest_version('edge', [
            {'Product': 'Beta', 'Releases': [{'Platform': 'Windows', 'Architecture': 'x64', 'ProductVersion': '999.0'}]},
            {'Product': 'Stable', 'Releases': [{'Platform': 'Windows', 'Architecture': 'x64', 'ProductVersion': '140.0'}]}]))


if __name__ == '__main__':
    unittest.main()
