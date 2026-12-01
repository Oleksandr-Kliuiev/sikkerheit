import copy
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from import_software import bind
from inventory_bridge import PlanningError, moment
from software_demo import AS_OF, demo


class NativeSoftwareImportTests(unittest.TestCase):
    def setUp(self):
        inventory, _, self.scope, self.org = demo()
        self.device = inventory['devices'][0]['deviceId']
        self.now = moment(AS_OF)
        self.document = {'schemaVersion': 'sikkerheit-windows-software-diagnostic-v1', 'capturedAt': AS_OF,
            'platform': 'windows', 'checkId': 'WIN-015', 'collectionStatus': 'collected', 'reasonCode': None,
            'evidence': inventory['devices'][0]['evidence'], 'identityBound': False, 'allUserProfilesCovered': False}

    def test_exact_reviewed_binding_preserves_evidence_age_and_never_claims_complete_fleet(self):
        result = bind(self.document, self.scope, self.org, self.device, self.now)
        self.assertFalse(result['complete'])
        self.assertEqual(AS_OF, result['capturedAt'])
        self.assertEqual(self.device, result['devices'][0]['deviceId'])
        self.document['evidence']['complete'] = False
        self.assertTrue(result['devices'][0]['evidence']['complete'])

    def test_wrong_organization_or_device_cannot_be_imported(self):
        for org, device in [('fedcba98-7654-4321-8abc-123456789abc', self.device),
                (self.org, 'fedcba98-7654-4321-8abc-123456789abc')]:
            with self.assertRaises(PlanningError): bind(self.document, self.scope, org, device, self.now)

    def test_claimed_automatic_identity_all_profiles_or_extra_field_are_refused(self):
        for field, value in [('identityBound', True), ('allUserProfilesCovered', True), ('platform', 'macos'),
                ('checkId', 'WIN-016'), ('extraField', 'unknown')]:
            doc = {**self.document, field: value}
            with self.subTest(field=field), self.assertRaises(PlanningError): bind(doc, self.scope, self.org, self.device, self.now)

    def test_future_observation_cannot_be_refreshed_by_import(self):
        with self.assertRaises(PlanningError): bind(self.document, self.scope, self.org, self.device, self.now - timedelta(hours=1))
        result = bind(self.document, self.scope, self.org, self.device, self.now + timedelta(days=2))
        self.assertEqual(AS_OF, result['devices'][0]['observedAt'])

    def test_failure_cannot_carry_collected_evidence_or_arbitrary_error_text(self):
        doc = {**self.document, 'collectionStatus': 'error', 'reasonCode': 'software_inventory_failed'}
        with self.assertRaises(PlanningError): bind(doc, self.scope, self.org, self.device, self.now)
        doc['evidence'] = None
        self.assertIsNone(bind(doc, self.scope, self.org, self.device, self.now)['devices'][0]['evidence'])
        doc['reasonCode'] = 'PRIVATE-PATH'
        with self.assertRaises(PlanningError): bind(doc, self.scope, self.org, self.device, self.now)


if __name__ == '__main__': unittest.main()
