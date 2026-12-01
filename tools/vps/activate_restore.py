#!/usr/bin/env python3
"""Open the restored web-service gate only after successful non-drill replay and owner review."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import os


def activate(root, report_file):
    status = json.loads((root / 'restore-status.json').read_text())
    report = json.loads(report_file.read_text())
    if not status.get('databaseImported') or report.get('drill') is not False or report.get('verification', {}).get('passed') is not True:
        raise ValueError('A verified database import and successful real replay are required')
    expected = datetime.fromisoformat(status['restoreSince'])
    if datetime.fromisoformat(report['since']) != expected:
        raise ValueError('Replay report belongs to a different restore point')
    started = datetime.fromisoformat(report['startedAt'])
    finished = datetime.fromisoformat(report['finishedAt'])
    if started < datetime.fromisoformat(status['databaseImportedAt']) or finished < started or finished > datetime.now(timezone.utc):
        raise ValueError('Replay report is stale or lies in the future')
    gate = root / 'config/restore-gate.json'
    temporary = gate.with_suffix('.partial')
    temporary.write_text(json.dumps({'state': 'ready', 'snapshotId': status['snapshotId'], 'since': status['restoreSince'],
                                     'replayFinishedAt': report['finishedAt']}, indent=2) + '\n')
    os.chmod(temporary, gate.stat().st_mode & 0o777)
    if os.geteuid() == 0: os.chown(temporary, gate.stat().st_uid, gate.stat().st_gid)
    temporary.replace(gate)
    status.update(replayRequired=False, serviceStartAllowed=True)
    (root / 'restore-status.json').write_text(json.dumps(status, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--confirm-owner-review', required=True, action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    activate(args.root.resolve(strict=True), args.report.resolve(strict=True))
    print(json.dumps({'serviceStartAllowed': True, 'jobsStillDisabled': True}))
