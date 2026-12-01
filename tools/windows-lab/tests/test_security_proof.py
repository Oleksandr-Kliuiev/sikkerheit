import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from windows_security_proof import verify


def proof():
    names = ['read_agent_database', 'read_protected_enrollment', 'open_installed_executable_for_write',
        'create_agent_configuration', 'registry_configuration_write_access', 'service_stop_right',
        'service_change_configuration_right', 'machine_cng_key_not_usable']
    logs = ['Application', 'Security', 'Microsoft-Windows-PowerShell/Operational']
    return [
        {'passed': True, 'system': False, 'administrator': False, 'sid': 'operator', 'integritySid': 'S-1-16-8192', 'checks': [{'name': n, 'passed': True} for n in names]},
        {'exitCode': 0, 'disabledMaximumPrivileges': True, 'administratorsDenyOnly': True, 'passwordUsed': False,
         'context': 'thread_impersonation', 'hostProcessSystem': True},
        {'passed': True, 'positiveControlChannels': logs, 'recordsReviewed': {n: 3 for n in logs}, 'credentialCanaries': 3, 'agentApplicationRecords': 2, 'findings': []},
        {'abandoned': 3, 'shouldExit': True, 'productionWorkerSha256': 'qualified', 'pid': 10, 'at': '2026-10-24T12:00:30Z'},
        {'exitCode': 1, 'pid': 10},
        {'pid': 11, 'serviceStarts': 2, 'lastCrashAt': 'present', 'abandoned': 0, 'shouldExit': False, 'at': '2026-10-24T12:01:32Z'},
        {'oldPid': 10, 'newPid': 11, 'events': [{'id': 7031, 'at': '2026-10-24T12:00:31Z'}]},
        {'slot': 1, 'serverPid': 20, 'at': '2026-10-24T12:00:00Z'},
        [{'slot': n, 'clientPid': 10, 'nativeNamespaceConnected': True, 'waitSeconds': 180, 'at': '2026-10-24T12:00:00Z'} for n in [2, 3]],
        'qualified', 'operator',
    ]


class SecurityProofTests(unittest.TestCase):
    def test_real_denials_and_live_native_controls_qualify(self):
        self.assertTrue(verify(*proof())['passed'])

    def test_privileged_child_empty_logs_or_secret_leak_refused(self):
        for change in [lambda p: p[0].update(administrator=True), lambda p: p[0]['checks'].pop(),
                       lambda p: p[1].update(context='unrestricted_system'),
                       lambda p: p[2]['recordsReviewed'].update(Security=0), lambda p: p[2].update(positiveControlChannels=[]),
                       lambda p: p[2]['findings'].append({'kind': 'credential'})]:
            value = proof(); change(value)
            with self.assertRaises(ValueError): verify(*value)

    def test_fake_exit_old_event_or_managed_only_wait_refused(self):
        for change in [lambda p: p[4].update(exitCode=0), lambda p: p[3].update(productionWorkerSha256='other'),
                       lambda p: p[5].update(pid=10), lambda p: p[6]['events'][0].update(at='2026-10-23T12:00:00Z'),
                       lambda p: p[7].update(serverPid=10), lambda p: p[8][0].update(nativeNamespaceConnected=False),
                       lambda p: p[8][0].update(at='2026-10-24T12:00:29Z')]:
            value = copy.deepcopy(proof()); change(value)
            with self.assertRaises(ValueError): verify(*value)


if __name__ == '__main__': unittest.main()
