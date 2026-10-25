#!/usr/bin/env python3
"""Verify actual elapsed offline Windows soak evidence. No accelerated mode can qualify."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def utc(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('Timezone required')
    return parsed.astimezone(timezone.utc)


def verify(plan, lines, now=None):
    errors = []
    now = now or datetime.now(timezone.utc)
    start, end = utc(plan['startedAtUtc']), utc(plan['notBeforeUtc'])
    if (plan.get('marker') != 'SikkerheitSoak-v1' or plan.get('requiredSeconds') != 604800
            or (end-start).total_seconds() != 604800 or plan.get('profile') != 'native-offline-seven-day'
            or plan.get('intervalSeconds') != 900 or plan.get('maximumGapSeconds') != 1800):
        errors.append('Invalid seven-day profile')
    if now < end:
        errors.append('Seven real days have not elapsed')
    samples, previous = [], '0' * 64
    for line in lines:
        entry = json.loads(line)
        digest = hashlib.sha256((previous + '\n' + entry['payload']).encode()).hexdigest()
        if entry['previous'] != previous or entry['sha256'] != digest:
            errors.append('Broken evidence hash chain')
        previous = entry['sha256']
        samples.append(json.loads(entry['payload']))
    if len(samples) < 673:
        errors.append('Insufficient observations (minimum 673)')
    if not samples:
        return {'passed': False, 'errors': errors, 'sampleCount': 0}
    times = [utc(s['utc']) for s in samples]
    if times[0] < start or (times[0]-start).total_seconds() > 120:
        errors.append('Missing initial observation')
    if times[-1] < end or times[-1] > now:
        errors.append('Missing final observation or future-dated evidence')
    gaps = [(b-a).total_seconds() for a, b in zip(times, times[1:])]
    if any(gap <= 0 or gap > 1800 for gap in gaps):
        errors.append('Observation gap or clock reversal')
    baseline = samples[0].get('snapshot', {})
    identities = ('installationId', 'publicKeyHash', 'dpapiHash')
    batches, scans = {}, set()
    last_sequence = -1
    for index, sample in enumerate(samples):
        snapshot = sample.get('snapshot', {})
        if sample.get('error') or not snapshot:
            errors.append('Observer error')
            continue
        if (snapshot.get('serviceState') != 'Running' or snapshot.get('account') != 'LocalSystem'
                or snapshot.get('startMode') != 'Auto' or not snapshot.get('dpapiDecrypts')):
            errors.append('Service or protected state unhealthy')
        if any(not baseline.get(k) or snapshot.get(k) != baseline[k] for k in identities):
            errors.append('Device identity or DPAPI changed')
        if sample.get('agentSha256') != samples[0].get('agentSha256') or not sample.get('agentSha256'):
            errors.append('Agent binary changed')
        if sample.get('configurationSha256') != samples[0].get('configurationSha256'):
            errors.append('Offline configuration changed')
        if (snapshot.get('path') != baseline.get('path') or
                '--Agent:Proxy=http://127.0.0.1:9' not in snapshot.get('path', '')):
            errors.append('Offline transport isolation changed')
        state = snapshot.get('state', {})
        if not state.get('deviceId') or state['deviceId'] != baseline.get('state', {}).get('deviceId'):
            errors.append('Enrolled device identity changed')
        if state.get('state') not in ('Active', 'Backoff'):
            errors.append('Agent left active/offline backoff state')
        if 'lastAliveAt' not in state or not -120 <= (times[index]-utc(state['lastAliveAt'])).total_seconds() <= 300:
            errors.append('Agent heartbeat stale')
        if state.get('lastCrashAt') != baseline.get('state', {}).get('lastCrashAt'):
            errors.append('Unexpected agent crash')
        if int(state.get('droppedBatchCount') or 0) or int(state.get('rejectedBatchCount') or 0):
            errors.append('Dropped or rejected batch')
        sequence = int(state.get('lastAssignedSequence') or 0)
        if sequence < last_sequence:
            errors.append('Sequence decreased')
        last_sequence = sequence
        configuration = sample.get('configuration') or {}
        if configuration.get('scanIntervalHours') != 24 or configuration.get('maxBufferDays', 0) < 8:
            errors.append('Unexpected offline collection or retention policy')
        queue = snapshot.get('batches', [])
        if sum(b['bytes'] for b in queue) > configuration.get('maxBufferBytes', 0):
            errors.append('Queue exceeded its configured byte limit')
        current = {b['scanId']: b for b in queue}
        for scan_id, batch in batches.items():
            age = (times[index]-utc(batch['completedAt'])).total_seconds()
            if age < configuration.get('maxBufferDays', 0)*86400 and scan_id not in current:
                errors.append('Unacknowledged batch disappeared before retention expiry')
        for scan_id, batch in current.items():
            if scan_id in batches and batches[scan_id] != batch:
                errors.append('Buffered batch changed')
            batches[scan_id] = batch
            scans.add(batch['completedAt'])
        if sample.get('workingSetBytes', 0) > 150*1024*1024:
            errors.append('Working set exceeded 150 MiB lab limit')
        if index:
            before = samples[index-1]
            if snapshot.get('boot') == before.get('snapshot', {}).get('boot'):
                tick_delta = (sample['tickMilliseconds']-before['tickMilliseconds'])/1000
                if abs(tick_delta-gaps[index-1]) > 120:
                    errors.append('Wall clock and monotonic clock disagree')
    ordered = sorted(utc(s) for s in scans)
    if len(ordered) < 7 or not ordered or (ordered[0]-start).total_seconds() > 27*3600:
        errors.append('Insufficient natural daily collections')
    if ordered and (times[-1]-ordered[-1]).total_seconds() > 27*3600:
        errors.append('Last daily collection missing')
    if any((b-a).total_seconds() > 27*3600 for a, b in zip(ordered, ordered[1:])):
        errors.append('Daily collection gap')
    return {'passed': not errors, 'status': 'passed_lab_only' if not errors else 'incomplete_or_failed',
            'errors': sorted(set(errors)), 'sampleCount': len(samples), 'uniqueScans': len(ordered),
            'observedSeconds': (times[-1]-times[0]).total_seconds(), 'finalSampleSha256': previous,
            'msiSha256': plan['msiSha256'], 'sourceTreeSha256': plan['sourceTreeSha256'],
            'architecture': plan['architecture'], 'unsignedLabOnly': plan['unsignedLabOnly']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    try:
        result = verify(json.loads((args.directory/'plan.json').read_text(encoding='utf-8-sig')),
                        (args.directory/'samples.jsonl').read_text(encoding='utf-8-sig').splitlines())
    except (KeyError, ValueError, TypeError, OSError) as error:
        result = {'passed': False, 'errors': ['Invalid evidence: '+type(error).__name__]}
    (args.directory/'verification.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['passed'] else 1)
