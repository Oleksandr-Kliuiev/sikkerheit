#!/usr/bin/env python3
"""Targeted lab patch, executed as root by Atera from a hash-verified private staging directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

BASE = Path('/Library/Application Support/Sikkerheit/Agent')
BIN = BASE / 'bin'
PLIST = Path('/Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist')
LABEL = 'system/no.vardahei.sikkerheit.agent'
STATUS = Path('/Library/Application Support/Sikkerheit.Agent.Status/status.json')
HELPER = BASE / 'verify-now.sh'


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, check=True):
    result = subprocess.run(args, capture_output=True, timeout=60)
    if check and result.returncode: raise RuntimeError('command_failed:' + args[0])
    return result


def guarded(path):
    current = path
    while current != Path('/'):
        assert current.exists() and not current.is_symlink(), 'unsafe_path'
        info = current.stat()
        assert info.st_uid == 0 and info.st_mode & 0o022 == 0, 'unsafe_owner_or_mode'
        current = current.parent


def status(): return json.loads(STATUS.read_text())


def stop():
    listing = run(['/bin/launchctl', 'print', LABEL], check=False)
    match = re.search(rb'^\s*pid = ([0-9]+)', listing.stdout, re.MULTILINE)
    pid = int(match.group(1)) if match else None
    run(['/bin/launchctl', 'bootout', LABEL], check=False)
    for _ in range(60):
        alive = False
        if pid is not None:
            try: os.kill(pid, 0); alive = True
            except ProcessLookupError: pass
        if not alive and run(['/bin/launchctl', 'print', LABEL], check=False).returncode != 0: return
        time.sleep(1)
    raise RuntimeError('agent_stop_timeout')


def start(version, previous_pid):
    run(['/bin/launchctl', 'bootstrap', 'system', str(PLIST)])
    for _ in range(60):
        try:
            value = status()
            if value['processId'] != previous_pid and value['agentVersion'] == version and value['serviceRunning'] and value['state'] == 'active':
                return value
        except (OSError, ValueError, KeyError): pass
        time.sleep(1)
    raise RuntimeError('agent_start_timeout')


def atomic_copy(source, target):
    temporary = target.with_name(target.name + '.quick-verification-new')
    assert not temporary.exists() and not temporary.is_symlink()
    with source.open('rb') as incoming, temporary.open('xb') as outgoing:
        shutil.copyfileobj(incoming, outgoing)
        outgoing.flush(); os.fsync(outgoing.fileno())
    temporary.chmod(0o644)
    temporary.replace(target)


def install(folder, expected_profile):
    assert os.geteuid() == 0 and folder.stat().st_uid == 0 and folder.stat().st_mode & 0o077 == 0
    profile = folder / 'profile.json'
    assert not profile.is_symlink() and sha(profile) == expected_profile
    spec = json.loads(profile.read_text())
    assert set(spec['oldFiles']) == {'Sikkerheit.Agent.dll', 'Sikkerheit.Agent.deps.json'}
    assert set(spec['newFiles']) == set(spec['oldFiles']) | {'verify-now.sh'}
    assert all(re.fullmatch('[a-f0-9]{64}', digest) for digest in [*spec['oldFiles'].values(), *spec['newFiles'].values()])
    assert all(re.fullmatch(r'[A-Za-z0-9_.-]+\.dll', name) for name in spec['referenceSha256'])
    assert run(['/bin/hostname', '-s']).stdout.decode().strip() == spec['host'] == 'Vardaheis-Mac-mini'
    assert run(['/usr/sbin/sysctl', '-n', 'hw.optional.arm64']).stdout.strip() == b'1'
    for path in [BIN, PLIST, STATUS]: guarded(path)
    assert not HELPER.exists() and not HELPER.is_symlink(), 'helper_already_exists'
    old = status()
    assert old['agentVersion'] == '0.3.9' and old['state'] == 'active' and not old['scanning']
    for name, digest in spec['oldFiles'].items():
        guarded(BIN / name); assert sha(BIN / name) == digest, 'unexpected_base:' + name
    for name, digest in spec['newFiles'].items():
        path = folder / name
        assert path.is_file() and not path.is_symlink() and sha(path) == digest, 'unexpected_payload:' + name
    for name, digest in spec['referenceSha256'].items():
        guarded(BIN / name); assert sha(BIN / name) == digest, 'reference_drift:' + name
    protected = {str(p): sha(p) for p in [BIN / 'appsettings.json', PLIST]}
    libraries = {p.name: sha(p) for p in BIN.glob('*.dll') if p.name != 'Sikkerheit.Agent.dll'}
    backup_parent = BASE / '.quick-verification-backups'
    if not backup_parent.exists(): backup_parent.mkdir(mode=0o700)
    guarded(backup_parent)
    backup = backup_parent / ('20261027-' + str(time.time_ns())); backup.mkdir(mode=0o700)
    for name in spec['oldFiles']: shutil.copyfile(BIN / name, backup / name)
    (backup / 'before.json').write_text(json.dumps({'status': old, 'protected': protected, 'libraries': libraries}, indent=2))
    stopped = False
    try:
        stopped = True; stop()
        for name in spec['oldFiles']: atomic_copy(folder / name, BIN / name)
        atomic_copy(folder / 'verify-now.sh', HELPER); HELPER.chmod(0o500)
        current = start(spec['version'], old['processId'])
        assert current['checkInIntervalHours'] == old['checkInIntervalHours'], 'check_in_interval_changed'
        assert all(sha(Path(p)) == digest for p, digest in protected.items())
        assert {p.name: sha(p) for p in BIN.glob('*.dll') if p.name != 'Sikkerheit.Agent.dll'} == libraries
        assert all(sha(BIN / name) == spec['newFiles'][name] for name in spec['oldFiles'])
    except BaseException:
        if stopped:
            stop()
            for name in spec['oldFiles']: atomic_copy(backup / name, BIN / name)
            if HELPER.exists() and sha(HELPER) == spec['newFiles']['verify-now.sh']: HELPER.unlink()
            restored = start(old['agentVersion'], old['processId'])
            (backup / 'rollback.json').write_text(json.dumps(restored, indent=2))
        raise
    result = {'updated': True, 'version': current['agentVersion'], 'processId': current['processId'],
        'previousProcessId': old['processId'], 'lastCheckInBefore': old['lastCheckInAt'],
        'lastCheckInAfterRestart': current['lastCheckInAt'], 'lastScanBefore': old['lastScanAt'],
        'checkInIntervalHours': current['checkInIntervalHours'], 'configurationAndLibrariesPreserved': True,
        'newKeysOrRegistrations': False, 'pkgReceiptUpdated': False, 'backup': str(backup), 'helper': str(HELPER)}
    (backup / 'result.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile-sha', required=True)
    args = parser.parse_args()
    assert re.fullmatch('[a-f0-9]{64}', args.profile_sha)
    install(Path(__file__).resolve().parent, args.profile_sha)
