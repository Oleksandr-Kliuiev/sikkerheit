"""Exact selectable policy IDs remain separate from opaque agent compatibility metadata."""
import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'development-package' / 'scripts'))
from contract_service import IDS as SERVICE_IDS
from validate_package import Report
from validate_contracts import check_catalog, load


class ServicePolicyValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context = load(ROOT / 'development-package')

    def test_services_are_selectable_but_inactive_by_default_and_system_ids_are_not_selectable(self):
        report = Report(); check_catalog(report, self.context)
        self.assertEqual([], report.errors)
        active = self.context['schemas']['PolicyConfiguration']['properties']['activeCheckIds']
        self.assertTrue(set(SERVICE_IDS) <= set(active['items']['enum']))
        self.assertFalse(set(SERVICE_IDS) & set(active['default']))
        self.assertFalse(any(cid.startswith('SYS-') for cid in active['items']['enum']))

    def test_missing_service_or_extra_system_or_future_id_is_refused_in_mutated_context_copy(self):
        for change in ('missing_service', 'extra_system', 'extra_future'):
            with self.subTest(change=change):
                context = copy.deepcopy(self.context)
                ids = context['schemas']['PolicyConfiguration']['properties']['activeCheckIds']['items']['enum']
                if change == 'missing_service': ids.remove('WEB-003')
                else: ids.append('SYS-001' if change == 'extra_system' else 'WIN-999')
                report = Report(); check_catalog(report, context)
                self.assertEqual([('contract', 'PolicyConfiguration.activeCheckIds must list the selectable Graph, agent, domain and service checks')], report.errors)


if __name__ == '__main__': unittest.main()
