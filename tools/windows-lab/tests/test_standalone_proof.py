import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from windows_standalone_proof import verify, NAMES


def inputs():
    user = {'passed': True, 'accountSid': 'new-user', 'usersMembership': True, 'administratorsMembership': False,
        'process': {'pid': 20, 'ownerSid': 'new-user'}, 'sessions': [{'id': '4097', 'type': 4}],
        'result': {'passed': True, 'tokenControlOnly': False,
            'identity': {'primarySid': 'new-user', 'effectiveSid': 'new-user', 'pid': 20, 'primaryTokenType': 1,
                'system': False, 'administrator': False, 'elevated': False, 'restricted': False, 'threadImpersonating': False,
                'integritySid': 'S-1-16-8192', 'elevationType': 1, 'logonIdHex': '0000000000001001', 'logonIdDecimal': '4097'},
            'access': {'passed': True, 'keyProvider': 'actual-provider', 'checks': [{'name': n, 'passed': True} for n in sorted(NAMES)]}}}
    control = copy.deepcopy(user); control['result']['tokenControlOnly'] = True
    before = {'pid': 10, 'installationId': 'own', 'dpapiSha256': 'cipher', 'dpapiDecrypts': True,
        'key': {'present': True, 'proofs': [{'provider': 'actual-provider', 'thumbprint': 'same'}]}}
    return [control, user, before, copy.deepcopy(before), {'efsEncrypted': False},
        {'logonType': 'Password', 'runLevel': 'Limited', 'passwordExported': False}, 'operator', '0000000000001000']


class StandaloneProofTests(unittest.TestCase):
    def test_actual_primary_user_and_independent_batch_logon_pass(self):
        self.assertTrue(verify(*inputs())['passed'])

    def test_impersonation_or_restricted_or_operator_token_cannot_substitute(self):
        for change in [lambda p: p[1]['result']['identity'].update(threadImpersonating=True),
                       lambda p: p[1]['result']['identity'].update(restricted=True),
                       lambda p: p[1]['result']['identity'].update(system=True),
                       lambda p: p[1]['result']['identity'].update(logonIdHex='0000000000001000'),
                       lambda p: p[1]['process'].update(ownerSid='operator'),
                       lambda p: p[1]['sessions'][0].update(type=3),
                       lambda p: p[1].update(administratorsMembership=True)]:
            value = inputs(); change(value)
            with self.assertRaises(ValueError): verify(*value)

    def test_empty_checks_s4u_exported_secret_missing_material_or_changes_fail(self):
        for change in [lambda p: p[1]['result']['access'].update(checks=[]),
                       lambda p: p[1]['result'].update(tokenControlOnly=True),
                       lambda p: p[5].update(logonType='S4U'), lambda p: p[5].update(passwordExported=True),
                       lambda p: p[2]['key'].update(present=False), lambda p: p[4].update(efsEncrypted=True),
                       lambda p: p[3].update(dpapiSha256='changed'),
                       lambda p: p[1]['result']['access'].update(keyProvider='missing-provider')]:
            value = inputs(); change(value)
            with self.assertRaises(ValueError): verify(*value)


if __name__ == '__main__': unittest.main()
