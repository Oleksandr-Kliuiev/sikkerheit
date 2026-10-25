"""Proof gates for a nonempty installed-agent queue, registered upgrade and exact receipt retry."""
from windows_vps_proof import verify_scm


def queue_continuity(before, after):
    for value in [before, after]:
        rows = value['queueProofs']
        if value['queuedBatches'] != 2 or [r['sequence'] for r in rows] != [2, 3]:
            raise ValueError('Two ordered real queued batches required')
        if len({r['scanId'] for r in rows}) != 2 or any(len(r['sha256']) != 64 or r['bytes'] <= 0 for r in rows):
            raise ValueError('Distinct scans and exact body proofs required')
        if int(value['state']['lastAssignedSequence']) != 3 or not value['dpapiDecrypts'] or not value['key']['present']:
            raise ValueError('Registered protected identity and sequence required')
    if before['queueProofs'] != after['queueProofs']:
        raise ValueError('Queued bytes or FIFO changed')
    if before['installationId'] != after['installationId'] or before['state']['deviceId'] != after['state']['deviceId']:
        raise ValueError('Registered identity changed')
    if before['dpapiSha256'] != after['dpapiSha256'] or before['key']['proofs'][0]['thumbprint'] != after['key']['proofs'][0]['thumbprint']:
        raise ValueError('Protected material changed')
    return {'passed': True, 'queuedBatches': 2, 'sequences': [2, 3]}


def scm_backlog(proof):
    value = verify_scm(proof, sequence=3)
    value.update(queue_continuity(proof['before'], proof['after']))
    return value


def receipt_retry(events, queued, backend, complete=False):
    rows = [e for e in events if e['kind'] == 'scan' and e.get('forwarded') and 200 <= e['status'] < 300]
    dropped = [e for e in rows if e.get('receiptDropped')]
    if len(dropped) != 1 or dropped[0]['sequence'] != 2 or dropped[0]['duplicate'] is not False:
        raise ValueError('Exactly one successful first receipt must be withheld after commit')
    expected = {r['sequence']: r for r in queued['queueProofs']}
    for event in rows:
        if event['sequence'] not in [2, 3]:
            continue
        body = expected[event['sequence']]
        if any(event[k] != body[k] for k in ['scanId', 'sha256', 'bytes']):
            raise ValueError('Retry differs from the persisted native batch')
    accepted = [b for b in backend['batches'] if b['sequence'] == 2]
    if len(accepted) != 1 or accepted[0]['scanId'] != expected[2]['scanId'] or accepted[0]['payloadHash'] != expected[2]['sha256']:
        raise ValueError('Actual committed unique sequence2 required')
    if not complete:
        if [b['sequence'] for b in backend['batches']] != [1, 2] or any(e['sequence'] == 3 for e in rows):
            raise ValueError('FIFO must hold sequence3 until sequence2 receipt')
    else:
        tail = [e for e in rows if e['sequence'] in [2, 3]]
        if [e['sequence'] for e in tail] != [2, 2, 3] or [e['duplicate'] for e in tail] != [False, True, False]:
            raise ValueError('Exact retry duplicate receipt must precede next FIFO batch')
        if [b['sequence'] for b in backend['batches']] != [1, 2, 3] or len(backend['observations']) != 72:
            raise ValueError('Exactly three unique persisted batches and 72 observations required')
        third = backend['batches'][2]
        if third['scanId'] != expected[3]['scanId'] or third['payloadHash'] != expected[3]['sha256']:
            raise ValueError('Actual FIFO tail payload differs from the native queued bytes')
    return {'passed': True, 'receiptLostAfterCommit': True, 'exactRetryAndFifo': complete}
