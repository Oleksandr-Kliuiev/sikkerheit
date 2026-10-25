"""The independent OS reference must catch a collector returning null for a known disabled screen lock."""
import copy
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('mac_root_collect', Path(__file__).resolve().parents[1] / 'mac_root_collect.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


class ScreenLockReferenceTests(unittest.TestCase):
    def test_native_disabled_phrase_rejects_unknown_and_accepts_false(self):
        ok = lambda text: {'exitCode': 0, 'stdout': text, 'stderr': ''}
        absent = {'exitCode': 1, 'stdout': '', 'stderr': ''}
        refs = {'consoleUid': 501, 'effectiveChildUid': ok('501'), 'lock': ok(''), 'screenSaver': absent,
                'power': ok('AC Power:\n displaysleep 0'), 'configuration': absent, 'payload': absent,
                'CriticalUpdateInstall': ok('1'), 'ConfigDataInstall': ok('1')}
        refs['lock']['stderr'] = '2026-10-23 21:20:39.212 sysadminctl[84034:43567004] screenLock is off'
        native = {'qualification': {'privilege': 'root', 'consoleReads': [
            {'uid': 501, 'executable': '/usr/sbin/sysadminctl'}, {'uid': 501, 'executable': '/usr/bin/defaults'}]},
            'replacements': [], 'abandoned': 0, 'batch': {'observations': [
                {'checkId': 'MAC-009', 'evidence': {'passwordRequired': False, 'passwordDelaySeconds': None,
                    'screenSaverIdleSeconds': None, 'powerProfilesComplete': True, 'maxDisplayIdleSeconds': 0}},
                {'checkId': 'MAC-010', 'evidence': {'automaticSecurityUpdatesEnabled': True}}]}}
        self.assertTrue(LAB.compare(native, refs)['passed'])
        broken = copy.deepcopy(native)
        broken['batch']['observations'][0]['evidence']['passwordRequired'] = None
        result = LAB.compare(broken, refs)
        self.assertFalse(result['passed'])
        self.assertEqual(['password_requirement_and_delay'], [c['name'] for c in result['checks'] if not c['passed']])


if __name__ == '__main__':
    unittest.main()
