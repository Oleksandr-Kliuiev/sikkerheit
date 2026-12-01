"""Summarize saved A Dale policy/check modes without identifiers or evidence values."""
import argparse
from collections import Counter
import json
from pathlib import Path

COUNTS = {'WIN': 24, 'MAC': 10, 'LIN': 12, 'M365': 12, 'SYS': 9}


def summarize(snapshot):
    policy = snapshot['policy']; config = policy['configuration']
    if isinstance(config, str): config = json.loads(config)
    active = set(config['activeCheckIds']); checks = config['checks']
    expected = {f'{prefix}-{number:03}' for prefix, count in COUNTS.items() for number in range(1, count + 1)}
    if set(checks) != expected or not active <= expected: raise ValueError('unexpected catalog')
    modes = []
    for check in sorted(expected):
        mode = checks[check]['assessmentMode']
        if mode not in ('assessed', 'informational'): raise ValueError('unexpected mode')
        # Server rules derive from sources and do not use activeCheckIds as agent checks do.
        modes.append({'checkId': check, 'mode': mode, 'listedActive': None if check.startswith('SYS-') else check in active})
    devices = []
    for device in snapshot['devices']:
        if device['name'] == 'OPTIPLEX7040': alias = 'optiplex'
        elif device['platform'] == 'macos': alias = 'mini' if 'mini' in device['name'].lower() else 'other-mac'
        else: raise ValueError('unexpected device')
        batch = device['batch']; observations = batch['observations']
        ids = [item['checkId'] for item in observations]
        expected_prefix = 'WIN-' if alias == 'optiplex' else 'MAC-'
        if len(ids) != len(set(ids)) or any(not check.startswith(expected_prefix) or check not in expected for check in ids):
            raise ValueError('unexpected device observations')
        if any(row['collectionStatus'] not in ('collected', 'unavailable') for row in observations):
            raise ValueError('unexpected status')
        devices.append({'device': alias, 'batchPolicyVersion': batch['policyVersion'], 'batchCompletedAt': batch['completedAt'],
                        'statusCounts': dict(sorted(Counter(item['collectionStatus'] for item in observations).items())),
                        'checks': [{'checkId': item['checkId'], 'status': item['collectionStatus'],
                                    'mode': checks[item['checkId']]['assessmentMode'], 'listedActive': item['checkId'] in active}
                                   for item in sorted(observations, key=lambda row: row['checkId'])]})
    if sorted(d['device'] for d in devices) != ['mini', 'optiplex', 'other-mac']:
        raise ValueError('unexpected device set')
    return {'capturedAt': snapshot['capturedAt'], 'policyVersion': policy['version'], 'modes': modes, 'devices': devices}


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('snapshot', type=Path); args = parser.parse_args()
    try:
        if args.snapshot.stat().st_size > 10_000_000: raise ValueError('input too large')
        print(json.dumps(summarize(json.loads(args.snapshot.read_text())), indent=2))
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit('Invalid or unreadable saved input') from None


if __name__ == '__main__': main()
