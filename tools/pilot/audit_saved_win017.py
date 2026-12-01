"""Compare saved Defender exclusion availability without disclosing exclusion values."""
import argparse
import json
from pathlib import Path

LISTS = ('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress')
FIELDS = ('tamperProtected', 'cloudProtection', 'blockAtFirstSeen', 'puaProtection', 'exclusionCount', 'asrRules')


def summarize(snapshot, probe):
    devices = [d for d in snapshot['devices'] if d['name'] == 'OPTIPLEX7040']
    if len(devices) != 1:
        raise ValueError('device not unique')
    rows = [r for r in devices[0]['batch']['observations'] if r['checkId'] == 'WIN-017']
    if len(rows) != 1:
        raise ValueError('observation not unique')
    row = rows[0]
    evidence = json.loads(row['evidence']) if isinstance(row['evidence'], str) else row['evidence']
    if row['source'] != 'agent' or row['collectionStatus'] not in ('collected', 'unavailable'):
        raise ValueError('unexpected metadata')
    sources = {}
    for source in ('defenderCmdlet', 'defenderWmi'):
        item = probe[source]
        if item['read'] not in ('success', 'error'):
            raise ValueError('unexpected source status')
        sources[source] = {'read': item['read'], 'nullLists': sum(item[k]['isNull'] is True for k in LISTS)}
    return {'snapshotCapturedAt': snapshot['capturedAt'], 'observationAt': row['observedAt'],
            'collectionStatus': row['collectionStatus'],
            'fields': {k: {'present': k in evidence, 'isNull': evidence.get(k) is None} for k in FIELDS},
            'laterProbeSources': sources,
            'hideFromUsers': probe['defenderCmdlet']['HideExclusionsFromLocalUsers']['value'] is True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path); parser.add_argument('probe', type=Path)
    args = parser.parse_args()
    try:
        if any(p.stat().st_size > 5_000_000 for p in (args.snapshot, args.probe)):
            raise ValueError('input too large')
        print(json.dumps(summarize(json.loads(args.snapshot.read_text()), json.loads(args.probe.read_text())), indent=2))
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit('Invalid or unreadable saved inputs') from None


if __name__ == '__main__':
    main()
