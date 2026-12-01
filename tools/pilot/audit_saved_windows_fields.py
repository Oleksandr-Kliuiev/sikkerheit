"""Validate saved Windows evidence and emit field names/counts only; requires existing jsonschema."""
import argparse
import json
from pathlib import Path
from jsonschema import Draft202012Validator


def summarize(snapshot, schema):
    lookup = {}
    for rule in schema['allOf']:
        check = rule.get('if', {}).get('properties', {}).get('checkId', {}).get('const')
        evidence = rule.get('then', {}).get('properties', {}).get('evidence')
        if check and check.startswith('WIN-') and evidence:
            if check in lookup: raise ValueError('duplicate evidence schema')
            lookup[check] = evidence
    devices = [item for item in snapshot['devices'] if item['name'] == 'OPTIPLEX7040']
    if len(devices) != 1: raise ValueError('device not unique')
    rows = devices[0]['batch']['observations']
    if len(rows) != 24 or {row['checkId'] for row in rows} != {f'WIN-{i:03}' for i in range(1, 25)}:
        raise ValueError('unexpected observations')
    result = []
    for row in sorted(rows, key=lambda item: item['checkId']):
        check = row['checkId']; definition = lookup[check]
        evidence = json.loads(row['evidence']) if isinstance(row['evidence'], str) else row['evidence']
        if row['collectionStatus'] not in ('collected', 'unavailable'): raise ValueError('invalid status')
        original_fields = set(row['evidenceFields'] or [])
        redacted = check == 'WIN-015'
        result.append({'checkId': check, 'status': row['collectionStatus'],
                       'missingRequiredKeys': [key for key in definition['required'] if key not in original_fields],
                       'nullRequiredKeys': None if redacted else [key for key in definition['required']
                                                                if key in evidence and evidence[key] is None],
                       'schemaErrorCount': None if redacted else len(list(Draft202012Validator(definition).iter_errors(evidence))),
                       'redactedSnapshot': redacted})
    return {'capturedAt': snapshot['capturedAt'], 'batchCompletedAt': devices[0]['batch']['completedAt'],
            'policyVersion': devices[0]['batch']['policyVersion'], 'checks': result}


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
