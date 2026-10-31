"""Validate a saved Linux batch, emitting only field names/counts; requires jsonschema."""
import argparse
from datetime import datetime
import json
from pathlib import Path
from jsonschema import Draft202012Validator


def time(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None: raise ValueError('timestamp requires timezone')
    return parsed


def summarize(snapshot, schema):
    definitions = {}
    for rule in schema['allOf']:
        check = rule.get('if', {}).get('properties', {}).get('checkId', {}).get('const')
        evidence = rule.get('then', {}).get('properties', {}).get('evidence')
        if check and check.startswith('LIN-') and evidence:
            if check in definitions: raise ValueError('duplicate evidence schema')
            definitions[check] = evidence
    batches = snapshot['batches']
    if not batches: raise ValueError('missing batch')
    latest = max(time(batch['receivedAt']) for batch in batches)
    candidates = [batch for batch in batches if time(batch['receivedAt']) == latest]
    if len(candidates) != 1: raise ValueError('ambiguous latest batch')
    batch = candidates[0]
    policies = [item for item in snapshot['policies'] if item['version'] == batch['policyVersion']]
    if len(policies) != 1: raise ValueError('policy revision not unique')
    config = policies[0]['configuration']
    if isinstance(config, str): config = json.loads(config)
    active = set(config['activeCheckIds'])
    rows = [item for item in snapshot['observations'] if item['scanBatchId'] == batch['id']]
    if len(rows) != 12 or {row['checkId'] for row in rows} != {f'LIN-{i:03}' for i in range(1, 13)}:
        raise ValueError('unexpected observations')
    checks = []
    for row in sorted(rows, key=lambda item: item['checkId']):
        check = row['checkId']; definition = definitions[check]
        evidence = json.loads(row['evidence']) if isinstance(row['evidence'], str) else row['evidence']
        if row['collectionStatus'] not in ('collected', 'unavailable'): raise ValueError('invalid status')
        mode = config['checks'][check]['assessmentMode']
        if mode not in ('informational', 'assessed'): raise ValueError('invalid mode')
        assessments = [item for item in snapshot['assessments'] if item['checkId'] == check]
        checks.append({'checkId': check, 'status': row['collectionStatus'], 'listedActive': check in active,
                       'policyMode': mode, 'savedAssessmentCount': len(assessments),
                       'allSavedInformationalWithoutResult': bool(assessments) and all(
                           item['assessmentMode'] == 'informational' and item['result'] is None for item in assessments),
                       'missingRequiredKeys': [k for k in definition['required'] if k not in evidence],
                       'nullRequiredKeys': [k for k in definition['required'] if k in evidence and evidence[k] is None],
                       'schemaErrorCount': len(list(Draft202012Validator(definition).iter_errors(evidence)))})
    return {'receivedAt': batch['receivedAt'], 'sequence': batch['sequence'],
            'policyVersion': batch['policyVersion'], 'checks': checks}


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


if __name__ == '__main__': main()
