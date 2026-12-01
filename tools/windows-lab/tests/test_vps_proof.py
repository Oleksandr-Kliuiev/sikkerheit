import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from windows_vps_proof import CHECKS, COMPANY, verify_backend, verify_scm

ORG = '11111111-1111-4111-8111-111111111111'


def fixture(count=1):
    device = {'id': 'device', 'platform': 'windows', 'configSchemaVersion': 2,
        'supportedCheckIds': sorted(CHECKS), 'capabilitiesObservedAt': '2026-10-24T10:00:00Z',
        'installationId': 'installation', 'keyThumbprint': 'thumbprint', 'lastAcceptedSequence': count, 'status': 'active'}
    proof = {'organization': {'id': ORG, 'status': 'active'}, 'activeTenantConnections': 0,
        'graphObservations': 0, 'devices': [device], 'keys': [{'revokedAt': None}],
        'batches': [{'scanId': str(i), 'sequence': i} for i in range(1, count + 1)],
        'observations': [{'checkId': c, 'collectionStatus': 'collected'} for _ in range(count) for c in CHECKS],
        'assessments': [{'checkId': c, 'assessmentMode': 'informational', 'result': None} for _ in range(count) for c in CHECKS],
        'sessions': count, 'findings': 0}
    point = {'snapshot': {'installationId': 'installation', 'state': {'deviceId': 'device'},
        'key': {'proofs': [{'thumbprint': 'thumbprint'}]}}}
    return proof, point


class VpsProofTests(unittest.TestCase):
    def test_scm_requires_this_crash_event_new_pid_and_persisted_identity(self):
        before = {'utc': '2026-10-24T10:00:00Z', 'pid': 100, 'serviceState': 'Running', 'serviceAccount': 'LocalSystem',
            'installationId': 'installation', 'key': {'present': True, 'proofs': [{'thumbprint': 'key'}]},
            'dpapiSha256': 'cipher', 'dpapiDecrypts': True, 'state': {'deviceId': 'device', 'lastAssignedSequence': '1', 'serviceStarts': '1', 'lastCrashAt': None}}
        after = copy.deepcopy(before)
        after.update(utc='2026-10-24T10:01:04Z', pid=200)
        after['state'].update(serviceStarts='2', lastCrashAt='2026-10-24T10:00:00Z')
        proof = {'before': before, 'after': after, 'seconds': 64, 'events': [{'id': 7031, 'at': '2026-10-24T10:00:01Z'}]}
        self.assertTrue(verify_scm(proof)['passed'])
        for fault in ['old_event', 'same_pid', 'wrong_key', 'early_restart']:
            value = copy.deepcopy(proof)
            if fault == 'old_event':
                value['events'][0]['at'] = '2026-10-24T09:59:00Z'
            elif fault == 'same_pid':
                value['after']['pid'] = value['before']['pid']
            elif fault == 'wrong_key':
                value['after']['key']['proofs'][0]['thumbprint'] = 'different'
            else:
                value['seconds'] = 1
            with self.assertRaises(ValueError):
                verify_scm(value)

    def test_persisted_first_and_second_scans(self):
        for count in [1, 2]:
            proof, point = fixture(count)
            self.assertEqual(verify_backend(proof, point, ORG, count)['observations'], 24 * count)

    def test_missing_or_surplus_observation_cannot_advance(self):
        for change in ['missing', 'duplicate', 'unavailable']:
            proof, point = fixture()
            if change == 'missing':
                proof['observations'].pop()
            elif change == 'duplicate':
                proof['observations'].append(copy.deepcopy(proof['observations'][0]))
            else:
                proof['observations'][0]['collectionStatus'] = 'unavailable'
            with self.assertRaises(ValueError):
                verify_backend(proof, point, ORG, 1)

    def test_wrong_device_platform_protocol_or_identity(self):
        for key, value in [('platform', 'macos'), ('configSchemaVersion', 1), ('installationId', 'other'),
                ('id', 'other'), ('keyThumbprint', 'other'), ('supportedCheckIds', []), ('capabilitiesObservedAt', None)]:
            proof, point = fixture()
            proof['devices'][0][key] = value
            with self.assertRaises(ValueError):
                verify_backend(proof, point, ORG, 1)

    def test_company_and_connected_tenants_refused(self):
        proof, point = fixture()
        with self.assertRaises(ValueError):
            verify_backend(proof, point, COMPANY, 1)
        for key in ['activeTenantConnections', 'graphObservations', 'findings']:
            proof, point = fixture()
            proof[key] = 1
            with self.assertRaises(ValueError):
                verify_backend(proof, point, ORG, 1)

    def test_duplicate_scan_sequence_and_assessed_results_refused(self):
        proof, point = fixture(2)
        proof['batches'][1]['scanId'] = proof['batches'][0]['scanId']
        with self.assertRaises(ValueError):
            verify_backend(proof, point, ORG, 2)
        proof, point = fixture()
        proof['assessments'][0]['result'] = 'pass'
        with self.assertRaises(ValueError):
            verify_backend(proof, point, ORG, 1)

    def test_local_revoke_signal_requires_both_real_revocations(self):
        proof, point = fixture(2)
        with self.assertRaises(ValueError):
            verify_backend(proof, point, ORG, 2, revoked=True)
        proof['devices'][0]['status'] = 'revoked'
        with self.assertRaises(ValueError):
            verify_backend(proof, point, ORG, 2, revoked=True)
        proof['keys'][0]['revokedAt'] = '2026-10-24T10:00:00Z'
        self.assertTrue(verify_backend(proof, point, ORG, 2, revoked=True)['passed'])


if __name__ == '__main__':
    unittest.main()
