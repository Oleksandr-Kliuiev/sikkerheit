"""Stop only the named Sikkerheit app when pilot cost, deadline or backup gates close."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from backup import Operations
from check_backup import healthy
from pilot_guard import check


def save(root, value):
    path = root / 'backups/pilot-watch.json'
    temporary = path.with_suffix('.partial')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    os.chmod(temporary, 0o600)
    temporary.replace(path)


def watch(root, end=False):
    # Stopping must work even after the writer credentials have expired.
    operations = Operations(root, 'sikkerheit-test', require_backup_credentials=False,
                            load_repository_credentials=False)
    report = {'checkedAt': datetime.now(timezone.utc).isoformat(), 'healthy': False,
              'onlyProject': 'sikkerheit-test', 'appStarted': False}
    if end:
        # Stop an ongoing backup before app stop so it cannot restart the app afterwards.
        subprocess.run(['systemctl', 'stop', 'sikkerheit-company-pilot-backup.timer',
                        'sikkerheit-company-pilot-watch.timer', 'sikkerheit-company-pilot-backup.service',
                        'sikkerheit-company-pilot-watch.service'], check=True, capture_output=True)
    try:
        with operations.lock():
            try:
                if end:
                    raise ValueError('pilot_window_closed')
                report['guard'] = check(operations.root)
                if not healthy(operations.root / 'backups/status.json', datetime.now(timezone.utc)):
                    raise ValueError('backup_missing_failed_or_older_than_26h')
                report['healthy'] = True
            except Exception as error:
                report['reason'] = str(error) if isinstance(error, ValueError) else type(error).__name__
                operations.compose('stop', 'app')
                report['ownAppStopConfirmed'] = not bool(operations.compose(
                    'ps', '--status', 'running', '--quiet', 'app').stdout.strip())
                if not report['ownAppStopConfirmed']:
                    raise ValueError('own_app_stop_not_confirmed')
            save(operations.root, report)
    except BlockingIOError:
        if end:
            raise
        # The backup takes this same lock; do not judge its intermediate status.
        return {'maintenanceInProgress': True, 'deferred': True, 'appStarted': False}
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--end', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = watch(args.root, args.end)
        print(json.dumps(result))
        raise SystemExit(0 if result.get('healthy') or result.get('deferred') or args.end else 1)
    except Exception as error:
        print(json.dumps({'watchFailed': True, 'errorType': type(error).__name__, 'appStarted': False}))
        raise SystemExit(1)
