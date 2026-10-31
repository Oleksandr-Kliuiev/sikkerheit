"""Compare saved weekly information rows without emitting identities or evidence."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path


def timestamp(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def summarize(report_file, source_file, html_file):
    saved = json.loads(report_file.read_text())
    facts = json.loads(source_file.read_text())['rows']
    report = saved['report']
    snapshot = report['snapshot']
    html = html_file.read_bytes()
    result = []
    for number in range(1, 7):
        check = f'M365-{number:03}'
        source = [row for row in facts if row['checkId'] == check]
        details = [row for row in snapshot['informationalChecks'] if row['checkId'] == check]
        source_keys = Counter((row['subjectType'], row['subjectKey'], timestamp(row['observedAt'])) for row in source)
        detail_keys = Counter((row['subject']['type'], row['subject']['key'], timestamp(row['observedAt'])) for row in details)
        result.append({'checkId': check, 'sourceRows': len(source), 'snapshotDetails': len(details),
                       'subjectsAndTimesMatch': bool(source) and source_keys == detail_keys,
                       'collectionStatuses': dict(Counter(row['collectionStatus'] for row in source)),
                       'modes': dict(Counter(row['mode'] for row in source)),
                       'htmlContainsId': check.encode() in html})
    systems = []
    for number in range(4, 10):
        check = f'SYS-{number:03}'
        coverage = [row for row in snapshot['coverage'].get('rows', []) if row['checkId'] == check]
        details = [row for row in snapshot['informationalChecks'] if row['checkId'] == check]
        unavailable = [row for row in snapshot.get('unavailable', []) if row['checkId'] == check]
        systems.append({'checkId': check, 'coverageRows': len(coverage), 'snapshotDetails': len(details),
                        'partialDataCount': sum(row['count'] for row in unavailable if row['reasonCode'] == 'partial_data'),
                        'htmlContainsId': check.encode() in html})
    return {'state': report['state'], 'periodStart': report['periodStart'], 'periodEnd': report['periodEnd'],
            'coveragePolicyVersion': snapshot['coverage']['policyVersion'], 'language': snapshot['language'],
            'htmlHashMatches': hashlib.sha256(html).hexdigest() == saved['fileSha256'], 'checks': result,
            'systemChecks': systems}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('source', type=Path)
    parser.add_argument('html', type=Path)
    args = parser.parse_args()
    try:
        if any(path.stat().st_size > 25_000_000 for path in (args.report, args.source, args.html)):
            raise ValueError('input too large')
        print(json.dumps(summarize(args.report, args.source, args.html), ensure_ascii=False, indent=2))
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit('Invalid or unreadable saved inputs') from None


if __name__ == '__main__':
    main()
