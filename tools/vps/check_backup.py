#!/usr/bin/env python3
"""Exit 1 when the most recent backup failed or a verified snapshot is older than the 26-hour daily SLA."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys


def healthy(path, now):
    status = json.loads(path.read_text())
    age = (now - datetime.fromisoformat(status['at'])).total_seconds()
    return status.get('state') == 'verified' and bool(status.get('snapshotId')) and 0 <= age <= 26 * 3600


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    args = parser.parse_args()
    try: valid = healthy(args.root / 'backups/status.json', datetime.now(timezone.utc))
    except (OSError, ValueError, KeyError): valid = False
    print(json.dumps({'backupHealthy': valid}))
    sys.exit(0 if valid else 1)
