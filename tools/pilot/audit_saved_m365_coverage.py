"""Summarize a saved local M365 draft without emitting identities or evidence."""
import argparse
from collections import Counter
import json
from pathlib import Path

IDS = tuple(f'M365-{number:03}' for number in range(1, 7))
LANGUAGES = ('nb', 'nn', 'en')


def summarize(draft, latest):
    snapshot = draft['snapshot']
    rows = snapshot['coverage']['rows']
    findings = snapshot['openAtEnd']
    unavailable = snapshot['unavailable']
    counts = latest['latestCounts']
    result = []
    for check in IDS:
        selected = [row for row in rows if row['checkId'] == check]
        latest_counts = Counter()
        for item in counts:
            if item['check_id'] == check and item['assessment_mode'] == 'assessed':
                latest_counts[item['result'] or 'null'] += item['n']
        snapshot_counts = Counter(row['result'] or 'null' for row in selected)
        result.append({
            'checkId': check,
            'snapshotResults': dict(sorted(snapshot_counts.items())),
            'latestResults': dict(sorted(latest_counts.items())),
            'countsMatch': bool(selected) and bool(latest_counts) and snapshot_counts == latest_counts,
            'openFindings': sum(item['checkId'] == check for item in findings),
            'unavailable': sum(item['count'] for item in unavailable if item['checkId'] == check),
            'idPresentInHtml': {language: check in draft['htmlByLanguage'][language] for language in LANGUAGES},
        })
    return {'draftOnly': not draft['reportCreated'] and not draft['genuineCompletedWeeklyReport'],
            'policyVersion': draft['policyVersion'], 'periodStart': draft['periodStart'],
            'periodEnd': draft['periodEnd'], 'checks': result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('draft', type=Path)
    parser.add_argument('latest', type=Path)
    args = parser.parse_args()
    try:
        if any(path.stat().st_size > 25_000_000 for path in (args.draft, args.latest)):
            raise ValueError('input too large')
        draft = json.loads(args.draft.read_text())
        latest = json.loads(args.latest.read_text())
        print(json.dumps(summarize(draft, latest), ensure_ascii=False, indent=2))
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit('Invalid or unreadable saved inputs') from None


if __name__ == '__main__':
    main()
