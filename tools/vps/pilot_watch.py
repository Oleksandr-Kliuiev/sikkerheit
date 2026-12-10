"""Backup and storage health. A window plan still stops the named app; a permanent plan never stops the service."""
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
from pilot_common import heartbeat, is_permanent, private_json
from pilot_guard import check
import service_health

BACKUP_SERVICE = 'sikkerheit-company-pilot-backup.service'


def save(root, value):
    path = root / 'backups/pilot-watch.json'
    temporary = path.with_suffix('.partial')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    os.chmod(temporary, 0o600)
    temporary.replace(path)


def window_plan(root):
    """Fail closed only for a readable plan with a write window; anything else must not lead to stopping the app."""
    try:
        settings = private_json(Path(root) / 'backup-credentials/pilot-plan.json')
    except Exception:
        return False
    return not is_permanent(settings) and 'endsAt' in settings


def backup_service_result():
    """Last result of the backup unit, or None when systemd cannot say; a failure before status.json is written shows here."""
    try:
        output = subprocess.run(['systemctl', 'show', BACKUP_SERVICE, '--property=Result', '--value'],
                                capture_output=True, check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return output.decode().strip() or None


def app_running(operations):
    try:
        return bool(operations.compose('ps', '--status', 'running', '--quiet', 'app').stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return None


def observe(operations, report):
    """Permanent operation: collect every problem and change nothing, so a failure is visible and the service stays up."""
    problems = []
    try:
        report['guard'] = check(operations.root)
    except Exception as error:
        problems.append(str(error) if isinstance(error, ValueError) else type(error).__name__)
    try:
        if not healthy(operations.root / 'backups/status.json', datetime.now(timezone.utc)):
            problems.append('backup_missing_failed_or_older_than_26h')
    except Exception:
        problems.append('backup_status_unreadable')
    report['backupServiceResult'] = backup_service_result()
    if report['backupServiceResult'] not in (None, 'success'):
        problems.append('backup_service_failed')
    report['appRunning'] = app_running(operations)
    if report['appRunning'] is False:
        problems.append('app_not_running')
    # Failures of the service itself (reports, jobs, collection, agents): the database answers even when the app is down.
    try:
        report['service'] = service_health.read(operations)
        problems.extend(service_health.problems(report['service']))
    except Exception:
        problems.append('service_health_unreadable')
    report['warnings'] = report.get('guard', {}).get('warnings', [])
    report['problems'] = problems
    report['healthy'] = not problems
    if problems:
        report['reason'] = problems[0]


def watch(root, end=False):
    # Stopping must work even after the writer credentials have expired.
    operations = Operations(root, 'sikkerheit-test', require_backup_credentials=False,
                            load_repository_credentials=False)
    fail_closed = window_plan(operations.root)
    if end and not fail_closed:
        # The end timers are removed by the permanent switch; a stray start must not stop anything.
        raise ValueError('end_refused_permanent_plan')
    report = {'checkedAt': datetime.now(timezone.utc).isoformat(), 'healthy': False,
              'onlyProject': 'sikkerheit-test', 'appStarted': False, 'failClosed': fail_closed}
    if end:
        # Stop an ongoing backup before app stop so it cannot restart the app afterwards.
        subprocess.run(['systemctl', 'stop', 'sikkerheit-company-pilot-backup.timer',
                        'sikkerheit-company-pilot-watch.timer', 'sikkerheit-company-pilot-backup.service',
                        'sikkerheit-company-pilot-watch.service'], check=True, capture_output=True)
    try:
        with operations.lock():
            if not fail_closed:
                observe(operations, report)
                save(operations.root, report)
                return report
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
        if not args.end and not result.get('deferred'):
            # Tell the outside world how this check went; a backup in progress is not a verdict.
            heartbeat(args.root, 'watch', bool(result.get('healthy')), result.get('reason'))
            warnings = result.get('warnings') or []
            heartbeat(args.root, 'notice', not warnings, ' '.join(str(w.get('code')) for w in warnings) if warnings else None)
        raise SystemExit(0 if result.get('healthy') or result.get('deferred') or args.end else 1)
    except Exception as error:
        reason = str(error) if isinstance(error, ValueError) else None
        print(json.dumps({'watchFailed': True, 'errorType': type(error).__name__, 'appStarted': False, 'reason': reason}))
        heartbeat(args.root, 'watch', False, reason or type(error).__name__)
        raise SystemExit(1)
