import copy
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import InvalidTool
import reports

VERSION = '0.76.1'
COMMIT = 'a'*40
CANARY = 'PRIVATE-SOURCE-SECRET-CANARY'
PURL = 'pkg:nuget/example@1.0.0'


def encode(value): return json.dumps(value).encode()


def secret():
    return {'RuleID': 'github-pat', 'StartLine': 1, 'EndLine': 1, 'File': 'src/app.cfg', 'Commit': COMMIT,
        **{key: CANARY for key in ('Line', 'Match', 'Secret', 'Description', 'Author', 'Email', 'Message', 'Fingerprint')}}


def config():
    return {'SchemaVersion': 2, 'Trivy': {'Version': VERSION}, 'Results': [{'Target': 'Dockerfile', 'Class': 'config',
        'MisconfSummary': {'Successes': 0, 'Failures': 1, 'Exceptions': 0},
        'Misconfigurations': [{'ID': 'DS-0002', 'Status': 'FAIL', 'Severity': 'HIGH', 'Message': CANARY,
            'Description': CANARY, 'CauseMetadata': {'Code': {'Lines': [{'Content': CANARY}]}}}]}]}


def sbom():
    return {'SchemaVersion': 2, 'Trivy': {'Version': VERSION}, 'Results': [{'Class': 'lang-pkgs', 'Type': 'nuget',
        'Packages': [{'Identifier': {'PURL': PURL}}], 'Vulnerabilities': [{'VulnerabilityID': 'CVE-2026-12345',
            'Severity': 'HIGH', 'PkgName': 'example', 'InstalledVersion': '1.0.0', 'FixedVersion': '2.0.0',
            'PkgIdentifier': {'PURL': PURL}, 'Description': CANARY, 'Title': CANARY, 'References': [CANARY]}]}]}


class ReportPrivacyTests(unittest.TestCase):
    def test_secret_reports_never_forward_source_values_identity_or_freeform_fingerprints(self):
        row = secret(); value = reports.gitleaks(encode([row, row]), 23, 'git-history', '8.30.1', commits={COMMIT})
        self.assertNotIn(CANARY, json.dumps(value)); self.assertEqual(1, len(value['findings']))
        self.assertFalse(value['findings'][0]['credentialValidated']); self.assertTrue(value['coverageComplete'])

    def test_secret_exit_mismatch_foreign_paths_commits_and_files_are_rejected(self):
        for code, rows in [(23, []), (0, [secret()]), (1, [])]:
            with self.assertRaises(InvalidTool): reports.gitleaks(encode(rows), code, 'git-history', '8.30.1', commits={COMMIT})
        for field, value in [('File', '../foreign'), ('File', '/Users/private/file'), ('StartLine', True), ('RuleID', 'raw secret')]:
            with self.assertRaises(InvalidTool): reports.gitleaks(encode([secret() | {field: value}]), 23, 'git-history', '8.30.1', commits={COMMIT})
        with self.assertRaises(InvalidTool): reports.gitleaks(encode([secret()]), 23, 'git-history', '8.30.1', commits={'b'*40})
        row = secret() | {'Commit': ''}
        with self.assertRaises(InvalidTool): reports.gitleaks(encode([row]), 23, 'worktree', '8.30.1', files={'other.cfg'})

    def test_unbound_or_empty_scope_is_never_a_complete_clean_history(self):
        self.assertFalse(reports.gitleaks(b'[]', 0, 'git-history', '8.30.1')['coverageComplete'])
        self.assertFalse(reports.gitleaks(b'[]', 0, 'worktree', '8.30.1', files=set())['coverageComplete'])
        self.assertTrue(reports.gitleaks(b'[]', 0, 'worktree', '8.30.1', files={'app.cfg'})['coverageComplete'])

    def test_configuration_reports_drop_code_and_keep_failures_when_coverage_is_incomplete(self):
        value = reports.config(encode(config()), 0, VERSION, expected_targets={'Dockerfile', 'missing/Dockerfile'})
        self.assertNotIn(CANARY, json.dumps(value)); self.assertFalse(value['coverageComplete'])
        self.assertEqual('issues_detected', value['status']); self.assertEqual('DS-0002', value['findings'][0]['id'])
        value = reports.config(encode(config()), 0, VERSION, expected_targets={'Dockerfile'})
        self.assertTrue(value['coverageComplete'])

    def test_empty_or_inconsistent_config_results_and_exceptions_cannot_be_complete(self):
        for mutate in [lambda d: d.update(Results=[]), lambda d: d['Results'][0]['MisconfSummary'].update(Failures=2),
                       lambda d: d['Results'][0]['Misconfigurations'][0].update(Status='EXCEPTION')]:
            value = config(); mutate(value)
            self.assertFalse(reports.config(encode(value), 0, VERSION, expected_targets={'Dockerfile'})['coverageComplete'])
        with self.assertRaises(InvalidTool): reports.config(encode(config()), 1, VERSION, expected_targets={'Dockerfile'})

    def test_vulnerability_source_text_is_dropped_and_every_expected_package_is_required(self):
        value = reports.vulnerabilities(encode(sbom()), 0, VERSION, 'sbom', expected_purls={PURL, 'pkg:npm/missing@1.0'})
        self.assertNotIn(CANARY, json.dumps(value)); self.assertFalse(value['coverageComplete']); self.assertEqual(1, len(value['findings']))
        value = reports.vulnerabilities(encode(sbom()), 0, VERSION, 'sbom', expected_purls={PURL})
        self.assertTrue(value['coverageComplete']); self.assertTrue(value['findings'][0]['packageBound'])
        self.assertFalse(reports.vulnerabilities(encode(sbom()), 0, VERSION, 'sbom')['coverageComplete'])

    def test_unrecognized_packages_never_disappear_into_a_clean_inventory(self):
        value = sbom(); value['Results'][0]['Packages'] = []
        parsed = reports.vulnerabilities(encode(value), 0, VERSION, 'sbom', expected_purls={PURL})
        self.assertFalse(parsed['coverageComplete']); self.assertFalse(parsed['findings'][0]['packageBound'])
        self.assertEqual('issues_detected', parsed['status'])

    def test_version_schema_enum_and_json_drift_are_refused(self):
        for mutate in [lambda d: d['Trivy'].update(Version='other'), lambda d: d.update(SchemaVersion=True),
                       lambda d: d['Results'][0]['Vulnerabilities'][0].update(Severity='NEW-SEVERITY')]:
            value = sbom(); mutate(value)
            with self.assertRaises(InvalidTool): reports.vulnerabilities(encode(value), 0, VERSION, 'sbom', expected_purls={PURL})
        for raw in (b'{"Results":[],"Results":[]}', b'{"number":NaN}', b'not-json', b'x'*(reports.MAX_REPORT+1)):
            with self.assertRaises(InvalidTool): reports.decode(raw)

    def test_image_needs_a_supported_operating_system_inventory(self):
        value = sbom(); value['Metadata'] = {'OS': {'Family': 'ubuntu', 'Name': '24.04', 'EOSL': False}}
        value['Results'][0]['Class'] = 'os-pkgs'
        self.assertTrue(reports.vulnerabilities(encode(value), 0, VERSION, 'image')['coverageComplete'])
        for os in ({}, {'Family': 'ubuntu', 'EOSL': True}):
            value['Metadata']['OS'] = os
            self.assertFalse(reports.vulnerabilities(encode(value), 0, VERSION, 'image')['coverageComplete'])


if __name__ == '__main__': unittest.main()
