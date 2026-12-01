#!/usr/bin/env python3
"""Offline four-hour internal-pilot profile. Reads evidence; never installs, deploys or changes production gates."""
import argparse
import datetime as dt
import hashlib
import json
import math
from pathlib import Path
import re
import uuid

SCENARIOS = {'network_recovery', 'lost_response_retry', 'process_restart', 'crash_during_write',
             'disk_full', 'write_denied', 'session_expiry', 'retention_expiry', 'clock_boundaries',
             'os_restart', 'sleep_wake'}
SHA = re.compile(r'^[0-9a-f]{64}$')


def read(root, name):
    path = root / name
    resolved = path.resolve(strict=True)
    if path.is_symlink() or not resolved.is_relative_to(root.resolve()) or path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError('Evidence must be a bounded file inside its directory')
    return path.read_bytes()


def number(value):
    if isinstance(value, bool) or not isinstance(value, (float, int)) or not math.isfinite(value) or value < 0:
        raise ValueError('Invalid resource sample')
    return value


def instant(value):
    stamp = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if stamp.tzinfo is None:
        raise ValueError('Evidence timestamps require a timezone')
    return stamp


def require(condition, message):
    if not condition:
        raise ValueError(message)


def same_hash(a, b):
    return isinstance(a, str) and SHA.fullmatch(a) and a == b


def scenario_assertions(name, a):
    """Reviewable results from the fault runner; a passed boolean or arbitrary text is insufficient."""
    if name == 'network_recovery':
        before, after = a['queuedBodyHashes'], a['receivedBodyHashes']
        require(isinstance(before, list) and 0 < len(before) <= 1000
                and all(isinstance(v, str) and SHA.fullmatch(v) for v in before)
                and len(set(before)) == len(before) and before == after
                and number(a['remainingQueueCount']) == 0 and number(a['duplicateRows']) == 0,
                'Network recovery requires exact FIFO delivery without duplicates')
    elif name == 'lost_response_retry':
        require(same_hash(a['firstBodySha256'], a['retryBodySha256'])
                and number(a['acceptedRows']) == 1 and number(a['duplicateRows']) == 0,
                'Lost-response retry must preserve bytes and a single accepted row')
    elif name in ('process_restart', 'os_restart', 'sleep_wake'):
        require(same_hash(a['identityBeforeSha256'], a['identityAfterSha256'])
                and same_hash(a['queueBeforeSha256'], a['queueAfterSha256'])
                and a['healthyAfter'] is True, 'Lifecycle must preserve identity and queued bytes')
        if name == 'process_restart':
            require(number(a['nextSequence']) > number(a['lastAssignedSequence']), 'Sequence rolled back')
        elif name == 'os_restart':
            require(a['bootIdentityChanged'] is True and a['startedAutomatically'] is True, 'Real OS restart required')
        else:
            require(a['resumed'] is True and number(a['sleepSeconds']) >= 5, 'Real sleep/wake required')
    elif name in ('crash_during_write', 'disk_full', 'write_denied'):
        code = {'crash_during_write': 'process_terminated', 'disk_full': 'SQLITE_FULL', 'write_denied': 'SQLITE_READONLY'}[name]
        require(a['faultObserved'] is True and a['faultCode'] == code and a['integrityCheck'] == 'ok'
                and number(a['partialBatchRows']) == 0
                and number(a['queueCountBefore']) == number(a['queueCountAfter'])
                and number(a['nextSequence']) > number(a['lastAssignedSequence']), 'Atomic recovery proof incomplete')
    elif name == 'session_expiry':
        require(a['expiredSessionAccepted'] is False and a['renewedSessionAccepted'] is True
                and number(a['duplicateRows']) == 0, 'Session-expiry recovery incomplete')
    elif name == 'retention_expiry':
        require(number(a['expiredRemaining']) == 0 and number(a['expectedLive']) > 0
                and number(a['liveRemaining']) == number(a['expectedLive']), 'Retention removed live data or retained expired data')
    elif name == 'clock_boundaries':
        require(a['timezone'] == 'Europe/Oslo' and number(a['dstWeekHours']) == 169
                and number(a['weeklyJobs']) == 1 and number(a['duplicateReports']) == 0,
                'Calendar/DST proof incomplete')


def qualify(directory):
    root = Path(directory)
    run = json.loads(read(root, 'pilot-run.json'))
    if run['profile'] != 'internal-pilot-4h' or run['runtime'] != 'installed_agent':
        raise ValueError('Installed agent evidence required; a collector/storage harness is not sufficient')
    if run['platform'] not in ('windows', 'macos') or not SHA.fullmatch(run['agentSha256']):
        raise ValueError('Native platform and exact agent SHA-256 required')
    require(uuid.UUID(run['runId']).int != 0, 'A unique nonzero run UUID is required')
    require(hashlib.sha256(read(root, run['agentFile'])).hexdigest() == run['agentSha256'], 'Candidate artifact hash mismatch')
    if run['baselinePreserved'] is not True or run['cleanupPassed'] is not True:
        raise ValueError('Baseline preservation and cleanup require review')
    samples = [json.loads(line) for line in read(root, 'pilot-samples.jsonl').decode('utf-8-sig').splitlines() if line.strip()]
    if len(samples) < 2:
        raise ValueError('Resource samples missing')
    elapsed = [number(s['elapsedSeconds']) for s in samples]
    stamps = [instant(s['at']) for s in samples]
    require(instant(run['startedAt']) <= stamps[0] < stamps[-1] <= instant(run['finishedAt']), 'Samples outside run boundaries')
    if elapsed[0] > 60 or elapsed[-1] - elapsed[0] < 14400:
        raise ValueError('Four real hours of samples required')
    wall_total = (stamps[-1] - stamps[0]).total_seconds()
    require(wall_total >= 14400 and abs(wall_total - (elapsed[-1] - elapsed[0])) <= 5,
            'Four real wall-clock hours matching the monotonic clock are required')
    for index in range(1, len(samples)):
        gap = elapsed[index] - elapsed[index - 1]
        wall = (stamps[index] - stamps[index - 1]).total_seconds()
        if gap <= 0 or gap > 90 or wall <= 0 or abs(wall - gap) > 5:
            raise ValueError('Non-monotonic, accelerated or incomplete sampling')
    cpu = [number(s['cpuSeconds']) for s in samples]
    require(all(b >= a for a, b in zip(cpu, cpu[1:])), 'CPU counter rolled back')
    limits = run['limits']
    for field in ('workingSetBytes', 'queueBytes', 'databaseBytes'):
        ceiling = number(limits[field])
        if ceiling == 0 or any(number(s[field]) > ceiling for s in samples):
            raise ValueError('Resource ceiling exceeded or missing: ' + field)
    cpu_limit = number(limits['cpuPercentOfOneCore'])
    require(0 < cpu_limit <= 1024 and 100 * (cpu[-1] - cpu[0]) / (elapsed[-1] - elapsed[0]) <= cpu_limit,
            'Process CPU ceiling exceeded or invalid')
    require(number(run['pid']) > 0, 'A positive agent PID is required')
    if any(s['agentSha256'] != run['agentSha256'] or s['runId'] != run['runId'] or s['pid'] != run['pid'] or s['healthy'] is not True for s in samples):
        raise ValueError('Sample artifact mismatch or unhealthy agent')
    scenarios = json.loads(read(root, 'pilot-scenarios.json'))
    if len(scenarios) != len(SCENARIOS) or {s['scenario'] for s in scenarios} != SCENARIOS:
        raise ValueError('All fault and lifecycle scenarios are required exactly once')
    for scenario in scenarios:
        if scenario['passed'] is not True or scenario['agentSha256'] != run['agentSha256']:
            raise ValueError('Failed/skipped scenario or artifact mismatch')
        proof = scenario['proof']
        if not SHA.fullmatch(proof['sha256']) or hashlib.sha256(read(root, proof['file'])).hexdigest() != proof['sha256']:
            raise ValueError('Scenario proof hash mismatch')
        details = json.loads(read(root, proof['file']))
        require(details['scenario'] == scenario['scenario'] and details['runId'] == run['runId']
                and details['platform'] == run['platform'] and details['agentSha256'] == run['agentSha256']
                and details['passed'] is True, 'Scenario proof binding mismatch')
        require(instant(run['startedAt']) <= instant(details['at']) <= instant(run['finishedAt']), 'Scenario outside run boundaries')
        scenario_assertions(scenario['scenario'], details['assertions'])
    return {'passed': True, 'profile': run['profile'], 'platform': run['platform'], 'agentSha256': run['agentSha256'],
            'observedSeconds': elapsed[-1] - elapsed[0], 'scenarios': sorted(SCENARIOS),
            'qualifiedFor': 'internal_pilot_only', 'longTermStabilityVerified': False,
            'productionReleaseApproved': False, 'proofReviewRequired': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    try:
        result = qualify(args.directory)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, UnicodeError) as error:
        result = {'passed': False, 'error': str(error)}
    print(json.dumps(result, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
