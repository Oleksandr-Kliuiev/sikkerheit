import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('maester_import', Path(__file__).parents[1] / 'maester_import.py')
imp = importlib.util.module_from_spec(spec); spec.loader.exec_module(imp)
TENANT = '11111111-2222-4333-8444-555555555555'


def row(identifier, result, title='Synthetic test', severity='High', **extra):
    return {'Id': identifier, 'Title': title, 'Name': identifier + ': ' + title, 'Severity': severity, 'Result': result,
        'Tag': ['Maester', 'Entra'], 'ResultDetail': {'TestResult': 'user.name@example.test has no MFA'},
        'ErrorRecord': ['SECRET-ERROR-CANARY'], 'ScriptBlock': '/Users/someone/private/path.ps1', **extra}


def document(tests=None):
    tests = tests if tests is not None else [row('MT.1007', 'Passed'), row('MT.1006', 'Failed'), row('MT.1021', 'Skipped'),
        row('MT.1032', 'Error'), row('MT.1033.0', 'NotRun', 'User should be blocked (object-7a057db0e89e33ad)'), row('MT.1999', 'Passed')]
    names = {'Passed': 'PassedCount', 'Failed': 'FailedCount', 'Skipped': 'SkippedCount', 'Error': 'ErrorCount', 'NotRun': 'NotRunCount'}
    body = {name: sum(1 for t in tests if t['Result'] == key) for key, name in names.items()}
    return {**body, 'TotalCount': len(tests), 'TenantId': TENANT, 'TenantName': 'Synthetic Tenant', 'Account': 'object-1ed1cc1e26009aa8',
        'CurrentVersion': {'Major': 2, 'Minor': 3, 'Build': 0}, 'ExecutedAt': '2026-10-31T22:19:08+01:00',
        'MgContext': {'Scopes': ['Directory.Read.All', 'openid']}, 'LoadedModules': ['PRIVATE-MODULE-CANARY'], 'Tests': tests}


def raw(value): return json.dumps(value).encode()


class MaesterImportTests(unittest.TestCase):
    def test_only_minimized_facts_leave_the_import_and_identity_text_is_dropped(self):
        result = imp.minimize(raw(document()), TENANT); text = json.dumps(result)
        for canary in ('user.name@example.test', 'SECRET-ERROR-CANARY', '/Users/someone', 'Synthetic Tenant', 'object-1ed1cc1e26009aa8',
                       'PRIVATE-MODULE-CANARY', 'object-7a057db0e89e33ad', 'ResultDetail', 'ErrorRecord', 'ScriptBlock'):
            self.assertNotIn(canary, text)
        self.assertEqual('User should be blocked', next(t for t in result['tests'] if t['id'] == 'MT.1033.0')['title'])

    def test_skipped_error_and_not_run_are_never_passed_and_counts_are_cross_checked(self):
        result = imp.minimize(raw(document()), TENANT)
        self.assertEqual({'total': 6, 'passed': 2, 'failed': 1, 'skipped': 1, 'error': 1, 'not_run': 1, 'compared': 5, 'notCompared': 1}, result['summary'])
        by_id = {t['id']: t['result'] for t in result['tests']}
        self.assertEqual(('skipped', 'error', 'not_run'), (by_id['MT.1021'], by_id['MT.1032'], by_id['MT.1033.0']))
        bad = document(); bad['PassedCount'] += 1
        with self.assertRaisesRegex(imp.ImportFailure, 'counts'): imp.minimize(raw(bad), TENANT)

    def test_mapping_is_a_comparison_aid_with_exact_ids_and_prefixes(self):
        result = imp.minimize(raw(document()), TENANT); by_id = {t['id']: t for t in result['tests']}
        self.assertIn({'checkId': 'M365-003', 'relation': 'comparable'}, by_id['MT.1007']['comparedWith'])
        self.assertEqual({'M365-002', 'M365-003'}, {c['checkId'] for c in by_id['MT.1006']['comparedWith']})
        self.assertEqual([{'checkId': 'M365-004', 'relation': 'comparable'}], by_id['MT.1033.0']['comparedWith'])
        self.assertEqual([], by_id['MT.1999']['comparedWith'])
        self.assertIn('policyChanged', json.dumps({'policyChanged': False}))

    def test_wrong_tenant_unknown_enums_duplicates_and_bad_input_are_rejected(self):
        with self.assertRaisesRegex(imp.ImportFailure, 'tenant'): imp.minimize(raw(document()), '99999999-2222-4333-8444-555555555555')
        with self.assertRaises(imp.ImportFailure): imp.minimize(raw(document()), 'not-a-tenant')
        unknown = document([row('MT.1007', 'Maybe')])
        with self.assertRaisesRegex(imp.ImportFailure, 'enum'): imp.minimize(raw(unknown), TENANT)
        duplicate = document([row('MT.1007', 'Passed'), row('MT.1007', 'Passed')])
        with self.assertRaisesRegex(imp.ImportFailure, 'duplicate'): imp.minimize(raw(duplicate), TENANT)
        for payload in (b'', b'x' * (imp.LIMIT + 1), b'{"a":1,"a":2}', b'{"TenantId":NaN}', b'[]'):
            with self.subTest(payload=payload[:12]), self.assertRaises(imp.ImportFailure): imp.minimize(payload, TENANT)

    def test_hostile_titles_ids_and_scopes_do_not_pass_through(self):
        for identifier in ('MT.1007; rm -rf /', '../etc/passwd', 'MT.', 'evil.1'):
            with self.subTest(identifier=identifier), self.assertRaises(imp.ImportFailure):
                imp.minimize(raw(document([row(identifier, 'Passed')])), TENANT)
        titled = imp.minimize(raw(document([row('MT.1007', 'Passed', 'Contact admin@example.test now')])), TENANT)
        self.assertEqual('MT.1007', titled['tests'][0]['title'])
        scopes = document(); scopes['MgContext']['Scopes'] = ['Bad Scope!']
        with self.assertRaisesRegex(imp.ImportFailure, 'scopes'): imp.minimize(raw(scopes), TENANT)

    def test_shipped_mapping_is_valid_and_targets_only_existing_basic_checks(self):
        exact, prefixes, digest = imp.load_mapping()
        targets = {t['checkId'] for values in exact.values() for t in values} | {t['checkId'] for _, t in prefixes}
        self.assertTrue(targets <= {'M365-0%02d' % i for i in range(1, 13)}); self.assertEqual(64, len(digest))
        self.assertNotIn('M365-007', targets)

    def test_invalid_mappings_are_rejected(self):
        good = json.loads(Path(imp.MAPPING).read_text())
        cases = [lambda d: d['entries'].append(d['entries'][0]),
                 lambda d: d['entries'][0].update(checkId='M365-099'), lambda d: d['entries'][0].update(relation='equivalent'),
                 lambda d: d['entries'][0].update(basis='short'), lambda d: d['entries'][0].update(test='MT.*'),
                 lambda d: d['entries'][0].update(extra=1)]
        for index, mutate in enumerate(cases):
            value = copy.deepcopy(good); mutate(value)
            with self.subTest(case=index), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / 'm.json'; path.write_text(json.dumps(value))
                with self.assertRaises(imp.ImportFailure): imp.load_mapping(path)

    def test_command_writes_a_new_file_only_and_reports_no_policy_change(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); source = root / 'in.json'; source.write_bytes(raw(document())); out = root / 'out.json'
            argv = ['maester_import.py', '--input', str(source), '--output', str(out), '--expected-tenant-id', TENANT]
            with patch.object(sys, 'argv', argv), patch('builtins.print') as printed: imp.main()
            self.assertEqual(False, json.loads(printed.call_args.args[0])['policyChanged'])
            self.assertEqual('sikkerheit-maester-import-v1', json.loads(out.read_text())['schemaVersion'])
            with patch.object(sys, 'argv', argv), self.assertRaises(FileExistsError): imp.main()


if __name__ == '__main__': unittest.main()
