"""Run on the VPS: change only AteraInventory__StopAt and recreate only the app.

Default (done 2026-11-01): move the date to the owner-approved 2026-12-31. With `remove` (2026-11-08, permanent
operation): set it to an empty value, which binds to no stop date; use it only if no app release folds this in first.
Add `dry` to only render and compare. Preconditions are checked before the change, the rendered compose configuration
may differ only in that variable, and the previous app command is run again if the new container does not become ready.
"""
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path('/srv/sikkerheit-test')
OPERATOR = Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation')
ARTIFACT = Path('/srv/sikkerheit-test-artifacts/atera-stopat-20261101')
APP, DB = 'sikkerheit-test-app-1', 'sikkerheit-test-db-1'
OLD, NEW = '2026-11-05T08:30:00+00:00', '2026-12-31T08:30:00+00:00'
KEY = 'AteraInventory__StopAt'
if 'remove' in sys.argv[1:]:
    ARTIFACT = Path('/srv/sikkerheit-test-artifacts/atera-stopat-permanent-20261108')
    OLD, NEW = '2026-12-31T08:30:00+00:00', ''


def run(args, timeout=120):
    return subprocess.run(args, capture_output=True, check=True, timeout=timeout).stdout


def inspect(name):
    return json.loads(run(['docker', 'inspect', name]))[0]


def app_state():
    value = inspect(APP)
    return {'image': value['Image'], 'env': sorted(value['Config']['Env']),
            'mounts': sorted([m['Source'], m['Destination'], m['RW']] for m in value['Mounts']),
            'networks': sorted(value['NetworkSettings']['Networks']), 'id': value['Id']}


def neighbors():
    result = {}
    for line in run(['docker', 'ps', '--format', '{{.Names}}']).decode().split():
        if line != APP:
            value = inspect(line)
            result[line] = [value['Id'], value['State']['StartedAt']]
    return result


def ready(timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen('https://sikkerheit.vardahei.tech/', timeout=5) as response:
                if response.status == 200 and inspect(APP)['State']['Running']:
                    return True
        except Exception:
            pass
        time.sleep(3)
    return False


def main():
    os.umask(0o022)
    if ARTIFACT.exists():
        raise ValueError('already_applied_or_partial')
    context = json.loads((OPERATOR / 'context.json').read_text())
    command = context['scheduledCommand']
    jobs = run(['docker', 'exec', DB, 'psql', '-U', 'postgres', '-d', 'sikkerheit', '-Atc',
                "select count(*) from job where state in ('queued','running')"]).decode().strip()
    if jobs != '0':
        raise ValueError('jobs_in_flight')
    before = app_state()
    if OLD not in [x.split('=', 1)[1] for x in before['env'] if x.startswith(KEY + '=')]:
        raise ValueError('unexpected_current_stopat')
    others = neighbors()
    with (ROOT / '.maintenance.lock').open('a') as lock:
        for attempt in range(40):
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(3)
        else:
            raise ValueError('maintenance_lock_busy')
        dry = 'dry' in sys.argv[1:]
        workdir = Path(tempfile.mkdtemp()) if dry else ARTIFACT
        if not dry:
            ARTIFACT.mkdir(mode=0o700)
        overlay = workdir / 'compose.stopat.json'
        overlay.write_text(json.dumps({'services': {'app': {'environment': {KEY: NEW}}}}))
        overlay.chmod(0o644)
        updated = [*command, '--file', str(overlay)]
        old_config = json.loads(run([*command, 'config', '--format', 'json']))
        new_config = json.loads(run([*updated, 'config', '--format', 'json']))
        expected = json.loads(json.dumps(old_config))
        expected['services']['app']['environment'][KEY] = NEW
        if new_config != expected or old_config['services']['app']['environment'][KEY] != OLD:
            raise ValueError('rendered_change_wider_than_stopat')
        if dry:
            print(json.dumps({'dryRun': True, 'renderedChangeOnlyStopAt': True, 'jobsInFlight': 0,
                              'currentStopAt': OLD, 'newStopAt': NEW, 'neighbors': len(others)}))
            return
        (ARTIFACT / 'before.json').write_text(json.dumps({'app': before, 'neighbors': others}, indent=2))
        run([*updated, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], 240)
        try:
            if not ready():
                raise ValueError('app_not_ready')
            after = app_state()
            expected_env = [x if not x.startswith(KEY + '=') else KEY + '=' + NEW for x in before['env']]
            if (after['image'] != before['image'] or sorted(after['env']) != sorted(expected_env)
                    or after['mounts'] != before['mounts'] or after['networks'] != before['networks']
                    or neighbors() != others):
                raise ValueError('unexpected_change_after_recreate')
        except BaseException:
            run([*command, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], 240)
            ready()
            (ARTIFACT / 'rolled-back').write_text('rolled back to the previous command\n')
            raise
        # Future operator commands must render the same configuration, so keep the overlay in both.
        previous = (OPERATOR / 'context.json').read_bytes()
        (ARTIFACT / 'context.json.before').write_bytes(previous)
        revised = json.loads(previous)
        for key in ('closedCommand', 'scheduledCommand'):
            revised[key] = [*revised[key], '--file', str(overlay)]
            run([*revised[key], 'config', '--quiet'])
        temporary = OPERATOR / 'context.json.partial'
        temporary.write_text(json.dumps(revised, indent=2) + '\n')
        original = (OPERATOR / 'context.json').stat()
        temporary.chmod(stat.S_IMODE(original.st_mode))
        os.chown(temporary, original.st_uid, original.st_gid)
        temporary.replace(OPERATOR / 'context.json')
    result = {'stopAt': NEW, 'appRecreated': True, 'image': after['image'], 'ready': True,
              'neighborsUnchanged': True, 'operatorContextUpdated': True}
    (ARTIFACT / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


try:
    main()
except Exception as error:
    print(json.dumps({'stopped': True, 'error': str(error) if isinstance(error, ValueError) else type(error).__name__}))
    sys.exit(1)
