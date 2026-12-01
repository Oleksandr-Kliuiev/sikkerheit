"""Validate saved M365 evidence without emitting identities or values; requires jsonschema."""
import argparse
from collections import Counter
import json
from pathlib import Path
from jsonschema import Draft202012Validator


def summarize(saved, schema):
    definitions = {}
    for rule in schema['allOf']:
        check = rule.get('if', {}).get('properties', {}).get('checkId', {}).get('const')
        evidence = rule.get('then', {}).get('properties', {}).get('evidence')
        if check and check.startswith('M365-') and evidence:
            if check in definitions: raise ValueError('duplicate evidence schema')
            definitions[check] = evidence
    rows = saved['rows']; results = []
    allowed = {f'M365-{number:03}' for number in range(1, 7)}
    if {row['checkId'] for row in rows} != allowed: raise ValueError('unexpected check set')
    for check in sorted(allowed):
        definition = definitions[check]; validator = Draft202012Validator(definition)
        group = [row for row in rows if row['checkId'] == check]
        missing, nulls = Counter(), Counter(); invalid = 0
        for row in group:
            evidence = row['evidence']
            if not isinstance(evidence, dict): raise ValueError('invalid evidence')
            missing.update(key for key in definition['required'] if key not in evidence)
            nulls.update(key for key in definition['required'] if key in evidence and evidence[key] is None)
            invalid += int(any(validator.iter_errors(evidence)))
        results.append({'checkId': check, 'rows': len(group), 'missingRequiredCounts': dict(sorted(missing.items())),
                        'nullRequiredCounts': dict(sorted(nulls.items())), 'invalidEvidenceRows': invalid})
    return {'checks': results}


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
