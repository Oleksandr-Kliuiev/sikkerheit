"""Reject unsafe checkpoint advancement unless actual VPS rows match the owned Windows agent."""
from collections import Counter
from datetime import datetime
from uuid import UUID

COMPANY = '01a16311-1796-750c-907d-f878392c5bb2'
CHECKS = {'WIN-%03d' % i for i in range(1, 25)}


def verify_scm(proof, sequence=1):
    before, after = proof['before'], proof['after']
    low = datetime.fromisoformat(before['utc'].replace('Z', '+00:00'))
    high = datetime.fromisoformat(after['utc'].replace('Z', '+00:00'))
    if low.tzinfo is None or high.tzinfo is None or high <= low:
        raise ValueError('Aware increasing UTC recovery interval required')
    if before['pid'] == after['pid'] or not 55 <= proof['seconds'] < 115:
        raise ValueError('New PID and actual configured SCM delay required')
    for snapshot in [before, after]:
        if snapshot['serviceState'] != 'Running' or snapshot['serviceAccount'] != 'LocalSystem' or not snapshot['key']['present']:
            raise ValueError('Running SYSTEM service and device key required')
    if before['installationId'] != after['installationId'] or before['state']['deviceId'] != after['state']['deviceId']:
        raise ValueError('SCM recovery changed identity')
    if before['key']['proofs'][0]['thumbprint'] != after['key']['proofs'][0]['thumbprint']:
        raise ValueError('SCM recovery changed CNG thumbprint')
    if not before['dpapiSha256'] or before['dpapiSha256'] != after['dpapiSha256'] or not after['dpapiDecrypts']:
        raise ValueError('SCM recovery lost protected enrollment')
    if int(before['state']['lastAssignedSequence']) != sequence or int(after['state']['lastAssignedSequence']) != sequence:
        raise ValueError('Unexpected sequence during crash recovery')
    if int(after['state']['serviceStarts']) <= int(before['state']['serviceStarts']) or not after['state']['lastCrashAt']:
        raise ValueError('Persisted crash telemetry required')
    # PowerShell 5.1's event query can include older local-time records. Do not accept those.
    events = [e for e in proof['events'] if e['id'] in (7031, 7034)
        and low <= datetime.fromisoformat(e['at'].replace('Z', '+00:00')) <= high]
    if not events:
        raise ValueError('SCM termination event inside this exact UTC interval required')
    return {'passed': True, 'recoverySeconds': proof['seconds'], 'oldPid': before['pid'], 'newPid': after['pid'],
        'eventsInExactUtcWindow': events}


def verify_backend(proof, point, organization_id, batches, *, revoked=False):
    org = str(UUID(organization_id))
    if org == COMPANY or proof['organization']['id'] != org:
        raise ValueError('Own disposable organization required')
    if proof['organization']['status'] != 'active' or proof['activeTenantConnections'] or proof['graphObservations']:
        raise ValueError('Unexpected laboratory scope')
    if len(proof['devices']) != 1:
        raise ValueError('Exactly one laboratory device required')
    device = proof['devices'][0]
    snapshot = point['snapshot']
    if device['platform'] != 'windows' or device['configSchemaVersion'] != 2:
        raise ValueError('Windows protocol v2 required')
    if set(device.get('supportedCheckIds') or []) != CHECKS or not device.get('capabilitiesObservedAt'):
        raise ValueError('Persisted 24-check capabilities required')
    if device['installationId'] != snapshot['installationId'] or device['id'] != snapshot['state']['deviceId']:
        raise ValueError('Installation/device identity mismatch')
    if device['keyThumbprint'] != snapshot['key']['proofs'][0]['thumbprint']:
        raise ValueError('CNG/public JWK thumbprint mismatch')
    if device['lastAcceptedSequence'] != batches or len(proof['batches']) != batches:
        raise ValueError('Exact sequence/batch count required')
    if len({b['scanId'] for b in proof['batches']}) != batches or sorted(b['sequence'] for b in proof['batches']) != list(range(1, batches + 1)):
        raise ValueError('Unique ordered native batches required')
    if Counter(o['checkId'] for o in proof['observations']) != Counter({c: batches for c in CHECKS}):
        raise ValueError('Exactly 24 observations per batch required')
    if any(o['collectionStatus'] != 'collected' for o in proof['observations']):
        raise ValueError('Unavailable observations do not qualify this expected-capable host')
    if Counter(a['checkId'] for a in proof['assessments']) != Counter({c: batches for c in CHECKS}):
        raise ValueError('Every native observation must have a persisted assessment')
    if any(a['assessmentMode'] != 'informational' or a['result'] is not None for a in proof['assessments']):
        raise ValueError('Informational laboratory assessments required')
    if proof['sessions'] < batches or proof['findings']:
        raise ValueError('Signed sessions required; unexpected findings refused')
    if revoked:
        if device['status'] != 'revoked' or not proof['keys'] or any(not k['revokedAt'] for k in proof['keys']):
            raise ValueError('Actual device and enrollment-key revocation must precede control signal')
    elif device['status'] != 'active':
        raise ValueError('Active laboratory device required')
    return {'passed': True, 'batches': batches, 'observations': 24 * batches,
        'assessments': 24 * batches, 'sessions': proof['sessions'], 'revoked': revoked}
