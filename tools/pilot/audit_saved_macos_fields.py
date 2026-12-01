"""Validate saved macOS evidence, emitting only field names/counts; requires jsonschema."""
import argparse
import json
from pathlib import Path
from jsonschema import Draft202012Validator


def summarize(snapshot, schema):
    definitions = {}
    for rule in schema['allOf']:
        check = rule.get('if', {}).get('properties', {}).get('checkId', {}).get('const')
        evidence = rule.get('then', {}).get('properties', {}).get('evidence')
        if check and check.startswith('MAC-') and evidence:
            if check in definitions: raise ValueError('duplicate evidence schema')
            definitions[check] = evidence
    devices = [device for device in snapshot['devices'] if device['platform'] == 'macos']
    if len(devices) != 2 or sum('mini' in d['name'].lower() for d in devices) != 1:
        raise ValueError('unexpected macOS devices')
    output = []
    for device in devices:
        rows = device['batch']['observations']
        if len(rows) != 10 or {row['checkId'] for row in rows} != {f'MAC-{i:03}' for i in range(1, 11)}:
            raise ValueError('unexpected observations')
        checks = []
        for row in sorted(rows, key=lambda item: item['checkId']):
            check = row['checkId']; definition = definitions[check]
            evidence = json.loads(row['evidence']) if isinstance(row['evidence'], str) else row['evidence']
            if row['collectionStatus'] not in ('collected', 'unavailable'): raise ValueError('invalid status')
            checks.append({'checkId': check, 'status': row['collectionStatus'],
                           'missingRequiredKeys': [k for k in definition['required'] if k not in evidence],
                           'nullRequiredKeys': [k for k in definition['required'] if k in evidence and evidence[k] is None],
                           'schemaErrorCount': len(list(Draft202012Validator(definition).iter_errors(evidence))),
                           'bundleFieldsPresent': [k for k in ('configurationBundleVersion', 'payloadBundleVersion') if k in evidence]})
        output.append({'device': 'mini' if 'mini' in device['name'].lower() else 'other-mac',
                       'batchCompletedAt': device['batch']['completedAt'], 'policyVersion': device['batch']['policyVersion'],
                       'checks': checks})
    return {'capturedAt': snapshot['capturedAt'], 'devices': output}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path); parser.add_argument('schema', type=Path)
    args = parser.parse_args()
    try:
        if any(path.stat().st_size > 10_000_000 for path in (args.snapshot, args.schema)):
            raise ValueError('input too large')
        print(json.dumps(summarize(json.loads(args.snapshot.read_text()), json.loads(args.schema.read_text())), indent=2))
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit('Invalid or unreadable saved inputs') from None


if __name__ == '__main__':
    main()
