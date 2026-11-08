"""Applies the switch to permanent operation on the VPS; the local dry run drives the same code against a sandbox.

Reads one JSON payload on stdin and prints one JSON result. Standard library only: the tools it replaces are never
imported here. Nothing changes until every hash and timer precondition has passed, and a later failure restores the
saved copies. It does not touch the application, the database, Caddy or any other project on the server.
"""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ARTIFACT = 'company-storage-permanent-20261108'
END_UNITS = ('sikkerheit-company-pilot-end', 'sikkerheit-company-m365-observation-end')
KEPT_TIMERS = ('sikkerheit-company-pilot-backup.timer', 'sikkerheit-company-pilot-watch.timer')
DROPIN = 'extension-20261101.conf'
CREDENTIALS = {'plan': 'pilot-plan.json', 'writer': 'b2-writer.json', 'monitor': 'b2-monitor.json'}
LOCK_WAIT_SECONDS = 900  # A backup holds the lock for minutes; wait instead of failing at the first attempt.


class Paths:
    def __init__(self, root='/srv/sikkerheit-test', artifacts='/srv/sikkerheit-test-artifacts',
                 source='/opt/sikkerheit', systemd='/etc/systemd/system'):
        self.root, self.artifacts, self.source, self.systemd = Path(root), Path(artifacts), Path(source), Path(systemd)
        self.credentials = self.root / 'backup-credentials'
        self.artifact = self.artifacts / ARTIFACT


class System:
    """The real host: systemd, the deployed guard and one read-only restic call with the new writer key."""

    def run(self, args, timeout=120, check=True):
        return subprocess.run(args, capture_output=True, check=check, timeout=timeout)

    def systemctl(self, *args, check=True):
        return self.run(['systemctl', *args], check=check).stdout.decode().strip()

    def is_active(self, unit):
        return self.systemctl('is-active', unit, check=False)

    def load_state(self, unit):
        return self.systemctl('show', '--property=LoadState', '--value', unit)

    def guard(self, paths):
        return json.loads(self.run(['/usr/bin/python3', '-I', str(paths.source / 'tools/vps/pilot_guard.py'),
                                    '--root', str(paths.root)], timeout=240).stdout)

    def writer_probe(self, paths):
        # Importing pilot_watch also proves the deployed tools work together before the switch is considered done.
        code = ('import sys; sys.path.insert(0, ' + repr(str(paths.source / 'tools/vps')) + '); import pilot_watch; from backup import Operations; '
                'Operations(' + repr(str(paths.root)) + ', "sikkerheit-test", ' + repr(str(paths.source / 'bin/restic'))
                + ').restic("cat", "config")')
        self.run(['/usr/bin/python3', '-I', '-c', code], timeout=240)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def unit_files(paths):
    files = []
    for unit in END_UNITS:
        files += [paths.systemd / (unit + '.timer'), paths.systemd / (unit + '.service'),
                  paths.systemd / (unit + '.timer.d') / DROPIN]
    return files


def tracked_files(paths, sources):
    """Every file the switch replaces or removes, mapped to its place in the saved copy."""
    tracked = {str(paths.source / rel): 'sources/' + rel for rel in sources}
    for name in CREDENTIALS.values():
        tracked[str(paths.credentials / name)] = 'credentials/' + name
    for path in unit_files(paths):
        tracked[str(path)] = 'systemd/' + str(path.relative_to(paths.systemd))
    return tracked


def current_hashes(paths, sources):
    return {path: (sha(path) if Path(path).is_file() and not Path(path).is_symlink() else None)
            for path in tracked_files(paths, sources)}


def verify_hashes(paths, sources, expected):
    actual = current_hashes(paths, sources)
    if set(expected) != set(actual):
        raise ValueError('expected_hash_set_mismatch')
    for path, value in actual.items():
        if value is None or value != expected[path]:
            raise ValueError('server_file_changed_' + Path(path).name)


def put(path, data, mode, uid, gid):
    path = Path(path)
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise ValueError('symlink_refused')
    temporary = path.with_name(path.name + '.permanent-partial')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    os.chown(temporary, uid, gid)
    os.chmod(temporary, mode)
    temporary.replace(path)


def replace_file(path, data):
    info = Path(path).stat()
    put(path, data, info.st_mode & 0o777, info.st_uid, info.st_gid)


def decode(value):
    return base64.b64decode(value, validate=True)


class maintenance_lock:
    """The same flock as backup, watch and releases; waits a bounded time, then refuses."""

    def __init__(self, path, timeout=LOCK_WAIT_SECONDS, interval=5):
        self.path, self.timeout, self.interval = Path(path), timeout, interval

    def __enter__(self):
        self.handle = self.path.open('a')
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fcntl.flock(self.handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    self.handle.close()
                    raise ValueError('maintenance_lock_busy') from None
                time.sleep(self.interval)

    def __exit__(self, *_):
        self.handle.close()


def check_material(payload):
    """The new plan and keys must be the permanent ones before anything on the server is touched."""
    plan = json.loads(decode(payload['plan']))
    if plan.get('permanent') is not True or 'endsAt' in plan or 'recoveryUntil' in plan:
        raise ValueError('payload_plan_not_permanent')
    for name in ('writer', 'monitor'):
        key = json.loads(decode(payload[name]))
        if key.get('permanent') is not True or key.get('expiresAt') is not None or not key.get('keyId'):
            raise ValueError('payload_' + name + '_key_not_permanent')
    if 'recovery' in payload:
        raise ValueError('recovery_key_must_stay_on_the_mac')


def save_copies(paths, sources):
    before = paths.artifact / 'before'
    before.mkdir(mode=0o700)
    manifest = {}
    for path, name in tracked_files(paths, sources).items():
        info = Path(path).stat()
        target = before / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copy2(path, target)
        manifest[path] = {'copy': name, 'mode': info.st_mode & 0o777, 'uid': info.st_uid, 'gid': info.st_gid, 'sha256': sha(path)}
    (before / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def restore(paths, system, manifest):
    """Put every saved file back byte for byte, then bring the two end timers back."""
    for path, entry in manifest.items():
        target = Path(path)
        target.parent.mkdir(mode=0o755, exist_ok=True)
        put(target, (paths.artifact / 'before' / entry['copy']).read_bytes(), entry['mode'], entry['uid'], entry['gid'])
        if sha(target) != entry['sha256']:
            raise ValueError('restore_mismatch_' + target.name)
    system.systemctl('daemon-reload')
    for unit in END_UNITS:
        system.systemctl('enable', '--now', unit + '.timer')


def remove_end_units(paths, system):
    for unit in END_UNITS:
        system.systemctl('disable', '--now', unit + '.timer')
    for unit in END_UNITS:
        (paths.systemd / (unit + '.timer')).unlink()
        (paths.systemd / (unit + '.service')).unlink()
        dropin = paths.systemd / (unit + '.timer.d') / DROPIN
        dropin.unlink()
        dropin.parent.rmdir()
    system.systemctl('daemon-reload')
    for unit in END_UNITS:
        system.systemctl('reset-failed', unit + '.timer', unit + '.service', check=False)
        if system.load_state(unit + '.timer') != 'not-found':
            raise ValueError('end_timer_still_loaded_' + unit)


def apply(payload, paths, system):
    if paths.artifact.exists():
        raise ValueError('already_applied_or_partial')
    sources = sorted(payload['sources'])
    server_plan = json.loads((paths.credentials / CREDENTIALS['plan']).read_text())
    if server_plan.get('permanent') is True:
        raise ValueError('plan_already_permanent')
    if server_plan.get('endsAt') != payload['previousEndsAt']:
        raise ValueError('plan_not_the_approved_window')
    check_material(payload)
    verify_hashes(paths, sources, payload['expectedHashes'])
    for timer in (*KEPT_TIMERS, *[unit + '.timer' for unit in END_UNITS]):
        if system.is_active(timer) != 'active':
            raise ValueError('timer_inactive_' + timer)
    with maintenance_lock(paths.root / '.maintenance.lock'):
        verify_hashes(paths, sources, payload['expectedHashes'])  # Again, now that backup and watch are excluded.
        paths.artifact.mkdir(mode=0o700)
        manifest = save_copies(paths, sources)
        try:
            for rel in sources:  # The code first: new tools accept the old plan, old tools would refuse the new one.
                replace_file(paths.source / rel, decode(payload['sources'][rel]))
            replace_file(paths.credentials / CREDENTIALS['plan'], decode(payload['plan']))
            replace_file(paths.credentials / CREDENTIALS['writer'], decode(payload['writer']))
            replace_file(paths.credentials / CREDENTIALS['monitor'], decode(payload['monitor']))
            remove_end_units(paths, system)
            guard = system.guard(paths)
            if guard.get('backupAllowed') is not True or guard.get('permanent') is not True:
                raise ValueError('guard_closed_after_switch')
            system.writer_probe(paths)
            for timer in KEPT_TIMERS:
                if system.is_active(timer) != 'active':
                    raise ValueError('timer_inactive_' + timer)
        except BaseException as error:
            outcome = {'failedWith': type(error).__name__, 'safeCode': str(error) if isinstance(error, ValueError) else None}
            try:
                restore(paths, system, manifest)
                (paths.artifact / 'rolled-back.json').write_text(json.dumps(outcome, indent=2) + '\n')
            except BaseException as rollback_error:
                outcome['rollbackFailedWith'] = type(rollback_error).__name__
                (paths.artifact / 'rollback-failed.json').write_text(json.dumps(outcome, indent=2) + '\n')
            raise
        result = {'permanent': True, 'appRestarted': False, 'endTimersRemoved': [unit + '.timer' for unit in END_UNITS],
                  'keptTimers': list(KEPT_TIMERS), 'replacedSources': sources, 'planSha256': sha(paths.credentials / CREDENTIALS['plan']),
                  'artifact': str(paths.artifact),
                  'guard': {key: guard.get(key) for key in ('backupAllowed', 'permanent', 'accountPlanType', 'creditsUsd',
                                                            'accountBytes', 'pilotCurrentBytes', 'versions', 'requests', 'warnings')}}
        (paths.artifact / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        return result


def rollback(payload, paths, system, clock=time.time):
    if not (paths.artifact / 'result.json').exists() or (paths.artifact / 'rolled-back.json').exists():
        raise ValueError('nothing_to_roll_back')
    # A Persistent timer whose date has passed would fire at enable and stop the service.
    if clock() >= payload['rollbackDeadlineEpoch']:
        raise ValueError('rollback_refused_end_dates_near_or_passed')
    manifest = json.loads((paths.artifact / 'before/manifest.json').read_text())
    with maintenance_lock(paths.root / '.maintenance.lock'):
        restore(paths, system, manifest)
        outcome = {'rolledBack': True, 'endTimersRestored': [unit + '.timer' for unit in END_UNITS],
                   'keptTimersActive': all(system.is_active(timer) == 'active' for timer in KEPT_TIMERS)}
        (paths.artifact / 'rolled-back.json').write_text(json.dumps(outcome, indent=2) + '\n')
        return outcome


def main():
    os.umask(0o077)
    mode = sys.argv[1]
    payload = json.load(sys.stdin)
    if mode == 'hashes':
        print(json.dumps(current_hashes(Paths(), payload['sources'])))
    elif mode == 'apply':
        print(json.dumps(apply(payload, Paths(), System())))
    elif mode == 'rollback':
        print(json.dumps(rollback(payload, Paths(), System())))
    else:
        raise ValueError('unknown_mode')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        safe = str(error) if isinstance(error, ValueError) else type(error).__name__
        print(json.dumps({'stopped': True, 'safeCode': safe}), file=sys.stderr)
        raise SystemExit(1)
