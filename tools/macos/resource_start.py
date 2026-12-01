"""Owner-approved installed-agent resource window. No enrollment, reboot, sleep or cleanup."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import sqlite3
import subprocess
import time

BASE = Path('/Library/Application Support/Sikkerheit/Agent')
AGENT = BASE / 'bin/Sikkerheit.Agent'
DLL = BASE / 'bin/Sikkerheit.Agent.dll'
DB = BASE / 'data/agent.db'
LABEL = 'no.vardahei.sikkerheit.agent'
PLIST = Path('/Library/LaunchDaemons') / (LABEL + '.plist')


def run(*args, check=True):
    return subprocess.run(list(map(str, args)), capture_output=True, text=True, check=check, timeout=40)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def service_pid():
    result = run('/bin/launchctl', 'print', 'system/' + LABEL, check=False)
    match = re.search(r'^\s*pid = ([0-9]+)$', result.stdout, re.M)
    return int(match[1]) if match else None


def stable_pid():
    until = time.monotonic() + 100
    while time.monotonic() < until:
        pid = service_pid()
        if pid and DB.is_file():
            time.sleep(2)
            if pid == service_pid():
                return pid
        time.sleep(1)
    raise RuntimeError('Installed launchd agent not stable')


def publish(root, value):
    public = Path('/private/tmp/sikkerheit-resource-status-' + value['runId'])
    if not public.exists():
        public.mkdir(mode=0o755)
        public.chmod(0o755)
    if public.is_symlink() or public.stat().st_uid != 0 or public.stat().st_mode & 0o022:
        raise ValueError('Unsafe public progress directory')
    temporary = public / 'status.tmp'
    with temporary.open('x') as stream:
        json.dump(value, stream)
    temporary.chmod(0o644)
    temporary.replace(public / 'status.json')
    (root / 'last-progress.json').write_text(json.dumps(value, indent=2) + '\n')


def start(root, profile):
    if Path('/private/tmp/sikkerheit-resource-status-' + profile['runId']).exists():
        raise ValueError('Resource run UUID already used')
    if digest(DLL) != profile['agentSha256'] or digest(AGENT) != profile['executableSha256']:
        raise ValueError('Installed payload differs from reviewed PKG')
    if (not DB.is_file() or DB.is_symlink() or DB.stat().st_uid != 0 or DB.stat().st_nlink != 1
            or DB.stat().st_mode & 0o077 or DB.parent.stat().st_uid != 0 or DB.parent.stat().st_mode & 0o077):
        raise ValueError('Private root database required')
    with (BASE / '.resource-window-owner').open('x') as marker:
        marker.write(profile['runId'])
    # A local configuration permits native offline collection without inventing a device or token.
    # Keep an actual enrolled device's policy intact.
    with sqlite3.connect(DB) as db:
        existing = dict(db.execute('select key,value from kv'))
    if 'configuration' not in existing:
        run('/bin/launchctl', 'bootout', 'system/' + LABEL)
        until = time.monotonic() + 40
        while run('/bin/launchctl', 'print', 'system/' + LABEL, check=False).returncode == 0:
            if time.monotonic() > until:
                raise RuntimeError('Service stop timed out')
            time.sleep(1)
        try:
            with sqlite3.connect(DB) as db:
                config = {'configSchemaVersion': 2, 'policyVersion': 1,
                          'activeCheckIds': ['MAC-%03d' % n for n in range(1, 11)],
                          'unsupportedCheckIds': [], 'scanIntervalHours': 24, 'checkInIntervalHours': 1,
                          'scanJitterMinutes': 0, 'maxBatchBytes': 262144, 'maxBufferBytes': 104857600,
                          'maxBufferDays': 7, 'lastAcceptedSequence': 0, 'lastAcceptedCompletedAt': None,
                          'minimumAgentVersion': '0.3.7', 'pendingScanRequestId': None,
                          'serverTime': datetime.now(timezone.utc).isoformat()}
                db.execute('insert into kv(key,value) values(?,?)', ('configuration', json.dumps(config)))
            profile['configurationSource'] = 'synthetic_local_offline_no_device_or_credentials'
        finally:
            run('/bin/launchctl', 'bootstrap', 'system', PLIST)
    else:
        profile['configurationSource'] = 'existing_configuration_unchanged'
    pid = stable_pid()
    until = time.monotonic() + 180
    while True:
        with sqlite3.connect('file:' + str(DB) + '?mode=ro', uri=True) as db:
            count = db.execute('select count(*) from batch').fetchone()[0]
        if count:
            break
        if time.monotonic() > until:
            raise RuntimeError('Installed native collection did not commit a batch')
        time.sleep(2)
    profile['agentPid'] = pid
    profile['nativeBatchCountAtStart'] = count
    profile['startedAt'] = datetime.now(timezone.utc).isoformat()
    (root / 'run.json').write_text(json.dumps(profile, indent=2) + '\n')
    label = 'no.vardahei.sikkerheit.lab.resource.' + profile['runId']
    descriptor = {'Label': label, 'ProgramArguments': ['/usr/bin/python3', '-I', str(root / 'resource_start.py'),
                  '--mode', 'run', '--root', str(root)], 'UserName': 'root', 'RunAtLoad': True,
                  'KeepAlive': False, 'Umask': 63, 'StandardOutPath': str(root / 'runner.stdout'),
                  'StandardErrorPath': str(root / 'runner.stderr')}
    job = root / 'sampler.plist'; job.write_bytes(plistlib.dumps(descriptor))
    run('/bin/launchctl', 'bootstrap', 'system', job)
    print(json.dumps({'started': True, 'runId': profile['runId'], 'root': str(root), 'agentPid': pid,
                      'job': label, 'requestedSeconds': 14400, 'nativeBatchCount': count}))


def sample(root, profile):
    command = [str(root / 'sampler/Sikkerheit.PilotSampler'), '--pid', str(profile['agentPid']),
               '--agent-assembly', str(DLL), '--agent-executable', str(AGENT), '--database', str(DB),
               '--output', str(root / 'evidence'), '--run-id', profile['runId'],
               '--duration-seconds', '14400', '--interval-seconds', '10']
    with (root / 'sampler.stdout').open('x') as out, (root / 'sampler.stderr').open('x') as err:
        process = subprocess.Popen(command, stdout=out, stderr=err)
        try:
            while True:
                code = process.poll()
                samples = root / 'evidence/pilot-samples.jsonl'
                rows = complete_rows(samples.read_bytes()) if samples.exists() else []
                last = json.loads(rows[-1]) if rows else None
                value = {'runId': profile['runId'], 'phase': 'running' if code is None else 'finished',
                         'samplerExitCode': code, 'agentPid': profile['agentPid'], 'samples': len(rows),
                         'observedSeconds': last['elapsedSeconds'] if last else 0,
                         'lastSampleAt': last['at'] if last else None, 'installedServiceVerified': service_pid() == profile['agentPid'],
                         'faultMatrixExecuted': False, 'fleetApproved': False}
                publish(root, value)
                if code is not None:
                    export_resource_evidence(root, profile['runId'])
                    return code
                time.sleep(30)
        finally:
            if process.poll() is None:
                process.terminate(); process.wait(timeout=15)
            marker = BASE / '.resource-window-owner'
            if marker.read_text() == profile['runId']:
                marker.unlink()


def complete_rows(raw):
    # The sampler flushes a JSONL writer in another process; ignore its unfinished last row.
    rows = raw.splitlines()
    if raw and not raw.endswith(b'\n'):
        rows = rows[:-1]
    return rows


def export_resource_evidence(root, run_id):
    # Only resource counters, the receipt and public program bytes. Never export SQLite or keys.
    destination = Path('/private/tmp/sikkerheit-resource-status-' + run_id) / 'evidence'
    destination.mkdir(mode=0o755); destination.chmod(0o755)
    manifest = {}
    for name in ('agent.dll', 'pilot-samples.jsonl', 'pilot-resource-receipt.json'):
        source = root / 'evidence' / name
        if not source.is_file() or source.is_symlink():
            raise ValueError('Missing regular sampler evidence')
        target = destination / name
        shutil.copyfile(source, target); target.chmod(0o644)
        manifest[name] = digest(target)
    target = destination / 'sha256.json'
    target.write_text(json.dumps(manifest, indent=2) + '\n'); target.chmod(0o644)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('start', 'run'), required=True)
    parser.add_argument('--root', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.root
    if os.geteuid() != 0 or root.is_symlink() or root.stat().st_uid != 0 or root.stat().st_mode & 0o077:
        raise SystemExit('Protected owner-approved root required')
    profile = json.loads((root / 'run.json').read_text())
    if not re.fullmatch(r'[0-9a-f-]{36}', profile['runId']):
        raise SystemExit('Explicit run UUID required')
    if args.mode == 'start':
        start(root, profile)
    else:
        raise SystemExit(sample(root, profile))
