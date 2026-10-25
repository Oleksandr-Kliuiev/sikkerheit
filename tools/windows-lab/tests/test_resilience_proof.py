import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from windows_resilience_proof import queue_continuity, receipt_retry


def snapshot():
    return {'installationId': 'installation', 'state': {'deviceId': 'device', 'lastAssignedSequence': '3'},
        'dpapiDecrypts': True, 'dpapiSha256': 'cipher', 'key': {'present': True, 'proofs': [{'thumbprint': 'jwk'}]},
        'queuedBatches': 2, 'queueProofs': [{'scanId': f'scan-{n}', 'sequence': n, 'bytes': 20, 'sha256': str(n)*64} for n in [2, 3]]}


class ResilienceProofTests(unittest.TestCase):
    def test_exact_queue_and_registered_identity_are_required(self):
        before = snapshot()
        self.assertTrue(queue_continuity(before, copy.deepcopy(before))['passed'])
        for field, value in [('installationId', 'other'), ('dpapiSha256', 'other'), ('queuedBatches', 0)]:
            bad = copy.deepcopy(before)
            bad[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                queue_continuity(before, bad)
        for mutate in [lambda x: x['queueProofs'].reverse(), lambda x: x['queueProofs'][0].update(sha256='0'*64),
                       lambda x: x['state'].update(deviceId='other')]:
            bad = copy.deepcopy(before); mutate(bad)
            with self.assertRaises(ValueError):
                queue_continuity(before, bad)

    def test_lost_receipt_and_exact_duplicate_precede_fifo(self):
        queue = snapshot()
        events = [{**queue['queueProofs'][0], 'kind': 'scan', 'status': 200, 'forwarded': True, 'duplicate': False, 'receiptDropped': True}]
        backend = {'batches': [{'sequence': 1, 'scanId': 'scan-1'}, {'sequence': 2, 'scanId': 'scan-2', 'payloadHash': '2'*64}]}
        self.assertTrue(receipt_retry(events, queue, backend)['passed'])
        events += [{**events[0], 'duplicate': True, 'receiptDropped': False},
                   {**queue['queueProofs'][1], 'kind': 'scan', 'status': 200, 'forwarded': True, 'duplicate': False, 'receiptDropped': False}]
        backend['batches'].append({'sequence': 3, 'scanId': 'scan-3', 'payloadHash': '3'*64}); backend['observations'] = [{}]*72
        self.assertTrue(receipt_retry(events, queue, backend, True)['passed'])
        for mutate in [lambda x: x[1].update(duplicate=False), lambda x: x[1].update(sha256='f'*64),
                       lambda x: x.reverse(), lambda x: x.pop(1)]:
            bad = copy.deepcopy(events); mutate(bad)
            with self.assertRaises(ValueError):
                receipt_retry(bad, queue, backend, True)
        bad_backend = copy.deepcopy(backend)
        bad_backend['batches'][1]['payloadHash'] = 'f'*64
        with self.assertRaises(ValueError):
            receipt_retry(events, queue, bad_backend, True)


if __name__ == '__main__':
    unittest.main()
