import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_m365_coverage.py'
spec = importlib.util.spec_from_file_location('audit_saved_m365_coverage', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedM365CoverageTests(unittest.TestCase):
    def test_missing_check_is_not_marked_matching_and_identity_is_not_emitted(self):
        draft = {'reportCreated': False, 'genuineCompletedWeeklyReport': False, 'policyVersion': 4,
                 'periodStart': 'start', 'periodEnd': 'end',
                 'htmlByLanguage': {'nb': 'M365-001', 'nn': 'M365-001', 'en': 'M365-001'},
                 'snapshot': {'coverage': {'rows': [{'checkId': 'M365-001', 'result': 'pass',
                                                       'subjectName': 'PRIVATE-CANARY'}]},
                              'openAtEnd': [], 'unavailable': []}}
        latest = {'latestCounts': [{'check_id': 'M365-001', 'assessment_mode': 'assessed',
                                    'result': 'pass', 'n': 1}]}
        result = module.summarize(draft, latest)
        self.assertTrue(result['checks'][0]['countsMatch'])
        self.assertFalse(result['checks'][1]['countsMatch'])
        self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
        latest['latestCounts'][0]['n'] = 2
        self.assertFalse(module.summarize(draft, latest)['checks'][0]['countsMatch'])


if __name__ == '__main__':
    unittest.main()
