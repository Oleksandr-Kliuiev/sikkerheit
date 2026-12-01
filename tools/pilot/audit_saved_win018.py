"""Compare saved WIN-018 probe and server evidence without revealing their values."""
import argparse
import json
from pathlib import Path

FIELDS = ('inactivitySeconds', 'uacEnabled', 'minimumPasswordLength', 'lockoutThreshold', 'scope')


def compare(probe, server):
    observed = probe['probe']['evidence']
    batch = server['device']['batch']
    row = batch['win018']
    evidence = row['evidence']
    if isinstance(evidence, str):
        evidence = json.loads(evidence)
    if row['source'] != 'agent' or row['collectionStatus'] not in ('collected', 'unavailable'):
        raise ValueError('unexpected metadata')
    if type(batch['sequence']) is not int or type(batch['policyVersion']) is not int or type(batch['isFull']) is not bool:
        raise ValueError('invalid batch metadata')
    return {'source': row['source'], 'collectionStatus': row['collectionStatus'],
            'sequence': batch['sequence'], 'policyVersion': batch['policyVersion'], 'isFull': batch['isFull'],
            'fields': {field: {'present': field in evidence, 'isNull': evidence.get(field) is None,
                               'matchesProbe': field in evidence and field in observed and evidence[field] == observed[field]}
                       for field in FIELDS}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('probe', type=Path)
    parser.add_argument('server', type=Path)
    args = parser.parse_args()
    try:
        if any(p.stat().st_size > 2_000_000 for p in (args.probe, args.server)):
            raise ValueError('input too large')
        print(json.dumps(compare(json.loads(args.probe.read_text()), json.loads(args.server.read_text())), indent=2))
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit('Invalid or unreadable saved inputs') from None


if __name__ == '__main__':
    main()
