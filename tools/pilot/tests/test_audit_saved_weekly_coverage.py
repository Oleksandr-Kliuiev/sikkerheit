import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

path = Path(__file__).resolve().parents[1] / 'audit_saved_weekly_coverage.py'
spec = importlib.util.spec_from_file_location('audit_saved_weekly_coverage', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SavedWeeklyCoverageTests(unittest.TestCase):
    def test_matching_private_subjects_and_timestamps_are_not_disclosed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            html = b'M365-001'; (root / 'report.html').write_bytes(html)
            row = {'checkId': 'M365-001', 'subjectType': 'user', 'subjectKey': 'PRIVATE-CANARY',
                   'observedAt': '2026-10-25T23:00:00Z', 'collectionStatus': 'collected', 'mode': 'informational'}
            (root / 'source.json').write_text(json.dumps({'rows': [row]}))
            detail = {'checkId': 'M365-001', 'subject': {'type': 'user', 'key': 'PRIVATE-CANARY'},
                      'observedAt': '2026-10-26T00:00:00+01:00'}
            saved = {'fileSha256': hashlib.sha256(html).hexdigest(), 'report': {'state': 'ready',
                     'periodStart': 'start', 'periodEnd': 'end', 'snapshot': {'language': 'nb',
                     'coverage': {'policyVersion': 2}, 'informationalChecks': [detail]}}}
            (root / 'report.json').write_text(json.dumps(saved))
            result = module.summarize(root / 'report.json', root / 'source.json', root / 'report.html')
            self.assertTrue(result['htmlHashMatches'])
            self.assertTrue(result['checks'][0]['subjectsAndTimesMatch'])
            self.assertFalse(result['checks'][1]['subjectsAndTimesMatch'])
            self.assertEqual(0, result['systemChecks'][0]['partialDataCount'])
            self.assertNotIn('PRIVATE-CANARY', json.dumps(result))
            detail['observedAt'] = '2026-10-26T00:01:00+01:00'
            (root / 'report.json').write_text(json.dumps(saved))
            self.assertFalse(module.summarize(root / 'report.json', root / 'source.json', root / 'report.html')['checks'][0]['subjectsAndTimesMatch'])


if __name__ == '__main__':
    unittest.main()
