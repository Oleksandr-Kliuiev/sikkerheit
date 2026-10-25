import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from windows_rdp_proof import EXPECTED, verify


def fixture():
    identity = dict(primarySid='lab', effectiveSid='lab', primaryTokenType=1, integritySid='S-1-16-8192',
        processSessionId=2, logonIdDecimal='4097', environmentUser='SkLab_example',
        system=False, administrator=False, elevated=False, restricted=False, threadImpersonating=False)
    proof = dict(passed=True, result=dict(passed=True, identity=identity, access=dict(publicFixtureReadable=True,
        checks=[dict(name=n, passed=True) for n in sorted(EXPECTED)])), ownerSid='lab', guiOwnerSid='lab',
        guiSessionId=2, logs=[dict(id='4097', type=10)], guiLogs=[dict(id='4097', type=10)],
        sessions=[dict(Id=2, Protocol=2, State=0, User='SkLab_example')], checks=[dict(passed=True)])
    material = dict(pid=10, installationId='own', dpapiSha256='same', dpapiDecrypts=True,
        key=dict(present=True, proofs=[dict(provider='actual', thumbprint='same')]))
    return [proof, 'lab', 'operator', material, copy.deepcopy(material)]


class RdpProofTests(unittest.TestCase):
    def test_real_remote_interactive_primary_token_and_material_pass(self):
        self.assertTrue(verify(*fixture())['passed'])

    def test_ps51_array_envelope_requires_exact_count_and_structure(self):
        value = fixture(); rows = value[0]['sessions']; value[0]['sessions'] = dict(value=rows, Count=len(rows))
        self.assertTrue(verify(*value)['passed'])
        value[0]['sessions']['Count'] = 0
        with self.assertRaises(ValueError): verify(*value)

    def test_batch_network_console_and_disconnected_sessions_cannot_substitute(self):
        changes = [lambda p: p[0]['logs'][0].update(type=4), lambda p: p[0]['guiLogs'][0].update(type=3),
            lambda p: p[0]['result']['identity'].update(processSessionId=0),
            lambda p: p[0]['sessions'][0].update(Protocol=0), lambda p: p[0]['sessions'][0].update(State=4)]
        self.reject(changes)

    def test_admin_impersonation_restricted_and_other_owner_fail(self):
        self.reject([lambda p: p[0]['result']['identity'].update(administrator=True),
            lambda p: p[0]['result']['identity'].update(threadImpersonating=True),
            lambda p: p[0]['result']['identity'].update(restricted=True),
            lambda p: p[0].update(ownerSid='operator'), lambda p: p[0].update(guiOwnerSid='operator')])

    def test_missing_denials_missing_actual_key_and_changed_identity_fail(self):
        self.reject([lambda p: p[0]['result']['access'].update(checks=[]),
            lambda p: p[0]['result']['access']['checks'][0].update(passed=False),
            lambda p: p[3]['key'].update(present=False), lambda p: p[4].update(dpapiSha256='changed'),
            lambda p: p[4].update(pid=11), lambda p: p[4]['key']['proofs'][0].update(provider='other')])

    def reject(self, changes):
        for change in changes:
            value = fixture(); change(value)
            with self.assertRaises(ValueError): verify(*value)


if __name__ == '__main__': unittest.main()
