#!/usr/bin/env python3
"""Compare the frozen offline queue with actual backend receipts after reconnecting."""
import argparse
import json
from pathlib import Path


def verify(samples, receipts, after):
    baseline = json.loads(json.loads(samples[-1])['payload'])['snapshot']
    frozen = baseline['batches']
    if len(frozen) < 7:
        raise ValueError('Seven buffered scans required')
    received = {r['scanId']: r for r in receipts}
    if len(received) != len(receipts):
        raise ValueError('Duplicate backend scan ID')
    ordered = []
    for batch in frozen:
        row = received.get(batch['scanId'])
        if row is None or int(row['sequence']) != batch['sequence'] or row['payloadSha256'] != batch['sha256']:
            raise ValueError('Backend did not accept identical queued bytes/sequence')
        ordered.append(row['receivedAt'])
    if ordered != sorted(ordered):
        raise ValueError('Backend receipts are not FIFO')
    if any(after['snapshot'].get(k) != baseline.get(k) for k in ('installationId', 'publicKeyHash', 'dpapiHash')):
        raise ValueError('Replay changed protected device identity')
    if after['snapshot']['batches'] or after['snapshot']['state']['state'] != 'Active':
        raise ValueError('Agent did not drain its queue and return Active')
    return dict(passed=True, identicalReceipts=len(frozen), fifo=True, queueEmpty=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    root = args.directory
    try:
        result = verify((root/'samples.jsonl').read_text().splitlines(),
                        json.loads((root/'server-receipts.json').read_text()),
                        json.loads((root/'after-replay.json').read_text(encoding='utf-8-sig')))
    except (KeyError, ValueError, TypeError, OSError) as error:
        result = dict(passed=False, error=str(error))
    (root/'replay-verification.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))
    raise SystemExit(0 if result['passed'] else 1)
