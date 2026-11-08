"""Owner-approved 2026-11-01 extension of the company pilot write window to 2026-12-31.

Modes (each is separate; nothing here runs without an explicit command):
  prepare  local only: write the extended plan (write window 70 days, recovery tail to 2027-01-31)
  aws      owner AWS login: move the explicit-deny cutoff of the existing writer/recovery policies
  vps      replace plan and new B2 keys on the VPS, extend two end timers by drop-in; no restart of app/DB/Caddy
"""
import argparse
import base64
import hashlib
import json
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pilot_common import WORK, ROOT, EXTENSION, AWS_BUCKET, ACCOUNT, is_permanent, plan, private_json, private_write, timestamp

ENDS_AT = '2026-12-31T08:37:31+00:00'
RECOVERY_UNTIL = '2027-01-31T08:37:31+00:00'
OBSERVATION_END_UTC = '2026-12-31 08:30:00 UTC'
PILOT_END_UTC = '2026-12-31 08:37:31 UTC'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']
SOURCES = ('tools/vps/pilot_common.py', 'tools/vps/pilot_guard.py', 'tools/vps/pilot_b2.py')


def prepare():
    if EXTENSION.exists():
        raise ValueError('extension_plan_exists')
    original = private_json(WORK / 'pilot-plan.json')
    value = {**original, 'endsAt': ENDS_AT, 'recoveryUntil': RECOVERY_UNTIL,
             'extension': {'approvedBy': 'owner', 'approvedOn': '2026-11-01', 'previousEndsAt': original['endsAt'],
                           'previousRecoveryUntil': original['recoveryUntil']}}
    private_write(EXTENSION, value)
    return {'extensionPlan': str(EXTENSION), 'endsAt': ENDS_AT, 'recoveryUntil': RECOVERY_UNTIL, 'effective': plan()['endsAt']}


def refuse_if_permanent():
    if is_permanent(plan()):
        raise ValueError('superseded_by_permanent_plan')


def aws_policies():
    import aws_temporary_access as owner
    from pilot_aws import aws, policy, free_plan, document
    refuse_if_permanent()
    owner.check_owner()
    out = WORK / 'extension'
    free_plan()
    result = {}
    for kind in ('writer', 'recovery'):
        name = 'SikkerheitCompanyPilot-' + kind + '-20261022'
        arn = f'arn:aws:iam::{ACCOUNT}:policy/{name}-boundary'
        desired = policy(kind)
        ref = document('../extension/aws-' + kind + '-policy.json', desired)
        meta = aws('iam', 'get-policy', '--policy-arn', arn)['Policy']
        current = aws('iam', 'get-policy-version', '--policy-arn', arn,
                      '--version-id', meta['DefaultVersionId'])['PolicyVersion']['Document']
        if current != desired:
            versions = aws('iam', 'list-policy-versions', '--policy-arn', arn)['Versions']
            if len(versions) >= 5:
                oldest = min((v for v in versions if not v['IsDefaultVersion']), key=lambda v: v['CreateDate'])
                aws('iam', 'delete-policy-version', '--policy-arn', arn, '--version-id', oldest['VersionId'])
            aws('iam', 'create-policy-version', '--policy-arn', arn, '--policy-document', ref, '--set-as-default')
        aws('iam', 'put-user-policy', '--user-name', name, '--policy-name', 'PilotScope', '--policy-document', ref)
        boundary = aws('iam', 'get-policy', '--policy-arn', arn)['Policy']
        if (aws('iam', 'get-policy-version', '--policy-arn', arn, '--version-id',
                boundary['DefaultVersionId'])['PolicyVersion']['Document'] != desired
                or aws('iam', 'get-user-policy', '--user-name', name, '--policy-name', 'PilotScope')['PolicyDocument'] != desired
                or aws('iam', 'list-user-policies', '--user-name', name)['PolicyNames'] != ['PilotScope']
                or aws('iam', 'list-attached-user-policies', '--user-name', name)['AttachedPolicies']):
            raise ValueError('aws_policy_readback_mismatch')
        cutoff = plan()['endsAt'] if kind == 'writer' else plan()['recoveryUntil']
        result[kind] = {'user': name, 'cutoff': cutoff, 'boundaryVersion': boundary['DefaultVersionId']}
    private_write(out / 'aws-result.json', result)
    return result


REMOTE = r'''
import base64, hashlib, json, os, pathlib, subprocess, sys, time, fcntl, shutil
os.umask(0o077)
payload = json.load(sys.stdin)
root = pathlib.Path('/srv/sikkerheit-test')
creds = root / 'backup-credentials'
artifact = pathlib.Path('/srv/sikkerheit-test-artifacts/company-storage-extension-20261101')
sha = lambda p: hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def run(args, timeout=120):
    return subprocess.run(args, capture_output=True, check=True, timeout=timeout).stdout
def put(path, data, mode=0o600, gid=0):
    path = pathlib.Path(path)
    if path.is_symlink() or any(p.is_symlink() for p in path.parents): raise ValueError('symlink_refused')
    tmp = path.with_name(path.name + '.ext-partial')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as out: out.write(data); out.flush(); os.fsync(out.fileno())
    os.chown(tmp, 0, gid); os.chmod(tmp, mode); tmp.replace(path)
if artifact.exists(): raise ValueError('extension_already_applied_or_partial')
for rel, expected in payload['currentSourceHashes'].items():
    if sha('/opt/sikkerheit/' + rel) != expected: raise ValueError('source_changed_' + pathlib.Path(rel).name)
plan = json.loads((creds / 'pilot-plan.json').read_text())
if plan['endsAt'] != payload['previousEndsAt']: raise ValueError('plan_not_original')
timers = ['sikkerheit-company-pilot-backup.timer', 'sikkerheit-company-pilot-watch.timer',
          'sikkerheit-company-pilot-end.timer', 'sikkerheit-company-m365-observation-end.timer']
for t in timers:
    if run(['systemctl', 'is-active', t]).strip() != b'active': raise ValueError('timer_inactive_' + t)
with (root / '.maintenance.lock').open('a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # backup/watch hold the same lock
    artifact.mkdir(mode=0o700)
    before = artifact / 'before'; before.mkdir(mode=0o700)
    for name in ('pilot-plan.json', 'b2-writer.json', 'b2-monitor.json'):
        shutil.copy2(creds / name, before / name)
    for rel in payload['currentSourceHashes']:
        shutil.copy2('/opt/sikkerheit/' + rel, before / pathlib.Path(rel).name)
    put(creds / 'pilot-plan.json', base64.b64decode(payload['plan']))
    put(creds / 'b2-writer.json', base64.b64decode(payload['writer']))
    put(creds / 'b2-monitor.json', base64.b64decode(payload['monitor']))
    for rel, data in payload['sources'].items():
        existing = pathlib.Path('/opt/sikkerheit/' + rel).stat()
        put('/opt/sikkerheit/' + rel, base64.b64decode(data), existing.st_mode & 0o777, existing.st_gid)
    for unit, when in payload['dropins'].items():
        d = pathlib.Path('/etc/systemd/system/' + unit + '.timer.d'); d.mkdir(mode=0o755, exist_ok=True)
        put(d / 'extension-20261101.conf', ('[Timer]\nOnCalendar=\nOnCalendar=' + when + '\n').encode(), 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'restart', 'sikkerheit-company-pilot-end.timer', 'sikkerheit-company-m365-observation-end.timer'])
guard = json.loads(run(['/usr/bin/python3', '-I', '/opt/sikkerheit/tools/vps/pilot_guard.py', '--root', str(root)], 180))
if guard.get('backupAllowed') is not True: raise ValueError('guard_closed_after_extension')
nxt = {}
for t in timers:
    nxt[t] = run(['systemctl', 'show', t, '--property=NextElapseUSecRealtime']).decode().strip()
result = {'guard': guard, 'nextElapse': nxt, 'appRestarted': False,
          'newPlanSha256': sha(creds / 'pilot-plan.json')}
(artifact / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result))
'''


def vps(dry_run):
    refuse_if_permanent()
    extended = plan()
    if extended['endsAt'] != ENDS_AT or not EXTENSION.exists():
        raise ValueError('prepare_first')
    b2 = WORK / 'b2-extension'
    for kind in ('writer', 'monitor', 'recovery'):
        if not (b2 / (kind + '.verified.json')).exists():
            raise ValueError('new_b2_keys_missing_' + kind)
    old = private_json(WORK / 'pilot-plan.json')
    payload = {
        'previousEndsAt': old['endsAt'],
        'plan': base64.b64encode(EXTENSION.read_bytes()).decode(),
        'writer': base64.b64encode((b2 / 'writer.json').read_bytes()).decode(),
        'monitor': base64.b64encode((b2 / 'monitor.json').read_bytes()).decode(),
        'sources': {rel: base64.b64encode((ROOT / rel).read_bytes()).decode() for rel in SOURCES},
        'currentSourceHashes': {},
        'dropins': {'sikkerheit-company-pilot-end': PILOT_END_UTC,
                    'sikkerheit-company-m365-observation-end': OBSERVATION_END_UTC},
    }
    expected = WORK / 'extension/server-before-hashes.json'
    payload['currentSourceHashes'] = private_json(expected)
    if dry_run:
        return {'dryRun': True, 'files': sorted(payload['sources']), 'dropins': payload['dropins'],
                'previousEndsAt': old['endsAt'], 'newEndsAt': extended['endsAt']}
    result = subprocess.run([*SSH, 'python3 -c ' + shlex.quote(REMOTE)], input=json.dumps(payload).encode(),
                            capture_output=True, timeout=300, check=False)
    if result.returncode:
        private_write(WORK / 'extension/vps-private-error.json', {'exitCode': result.returncode,
                      'stderr': result.stderr.decode(errors='replace')[-4096:]})
        raise ValueError('remote_extension_stopped_inspect_private_result')
    value = json.loads(result.stdout)
    private_write(WORK / 'extension/vps-result.json', value)
    return value


def record_server_hashes():
    """Read-only: hash the VPS copies of the files this extension will replace, for the later compare-and-swap."""
    script = ("import hashlib,json;print(json.dumps({r:hashlib.sha256(open('/opt/sikkerheit/'+r,'rb').read()).hexdigest()"
              " for r in " + repr(list(SOURCES)) + "}))")
    out = subprocess.run([*SSH, 'python3 -c ' + shlex.quote(script)], capture_output=True, timeout=60, check=True)
    value = json.loads(out.stdout)
    private_write(WORK / 'extension/server-before-hashes.json', value)
    return value


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'record-server-hashes', 'aws', 'vps', 'vps-dry-run'])
    args = parser.parse_args()
    try:
        print(json.dumps({'prepare': prepare, 'record-server-hashes': record_server_hashes, 'aws': aws_policies,
                          'vps': lambda: vps(False), 'vps-dry-run': lambda: vps(True)}[args.mode]()))
    except Exception as error:
        safe = str(error) if isinstance(error, ValueError) else type(error).__name__
        print(json.dumps({'stopped': True, 'safeCode': safe}), file=sys.stderr)
        raise SystemExit(1)
