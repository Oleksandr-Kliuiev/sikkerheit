"""Owner-authorized backup lock repair and exactly one service invocation; no app deployment."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from company_deployment import ROOT, SSH, private

WORK = ROOT / '.dev/company-backup-repair-20261023'
REMOTE = '/srv/sikkerheit-test-artifacts/company-backup-lock-20261023'
IMAGE = 'sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3'
UNIT = 'sikkerheit-company-pilot-backup.service'
DROPIN = '/etc/systemd/system/' + UNIT + '.d/20-maintenance-wait.conf'
SOURCE = ROOT / 'tools/vps/backup_lock.py'


def remote(code, phase, timeout=180):
    result = subprocess.run([*SSH, 'python3 -'], input=code.encode(), capture_output=True, timeout=timeout)
    private(WORK / (phase + '.stdout.private'), result.stdout)
    private(WORK / (phase + '.stderr.private'), result.stderr)
    if result.returncode:
        raise ValueError('remote_failed_' + phase)
    value = json.loads(result.stdout)
    private(WORK / (phase + '.json'), json.dumps(value, indent=2).encode())
    return value


def readonly_prelude():
    shared = (ROOT / 'tools/pilot/restore_fix_remote.py').read_text().split('\ndef preflight(')[0]
    shared = shared.replace("paths += list(Path('/etc/systemd/system').glob('sikkerheit-company-pilot-*'))",
                            "paths += [p for p in Path('/etc/systemd/system').glob('sikkerheit-company-pilot-*') if p.is_file()]")
    # This capture never writes error receipts onto the production server.
    shared += '\ndef run(args, timeout=120, data=None):\n    return subprocess.run(args,input=data,capture_output=True,check=True,timeout=timeout).stdout\n'
    return shared + '\n' + (ROOT / 'tools/pilot/repeat_collection_remote.py').read_text().split('\ndef check_closed(')[0]


def capture(phase):
    code = readonly_prelude() + '''
value=capture()
value['backupSource']={'path':str(Path('/opt/sikkerheit/tools/vps/backup.py').resolve()),
    'sha256':digest(Path('/opt/sikkerheit/tools/vps/backup.py'))}
value['backupUnit']=run(['systemctl','cat','sikkerheit-company-pilot-backup.service']).decode()
value['backupTimers']=run(['systemctl','show','sikkerheit-company-pilot-backup.timer',
    '--property=ActiveState,NextElapseUSecRealtime,LastTriggerUSec']).decode()
print(json.dumps(value))
'''
    value = remote(code, phase)
    snap = value['snapshot']
    if (snap['app']['imageId'] != IMAGE or snap['app']['jobsEnabled'] != 'true'
            or snap['app']['schedulerEnabled'] != 'true' or snap['ready']['status'] != 200):
        raise ValueError('live_scope_drift')
    if any(a['assessment_mode'] != 'informational' or a['result'] is not None or a['severity'] is not None
           for a in value['data']['assessments'] if a['check_id'].startswith('M365-')):
        raise ValueError('assessment_enabled')
    return {'ready': True, 'runs': len(value['data']['runs']), 'neighbors': len(snap['containers']) - 1,
            'imageId': snap['app']['imageId'], 'backupSourceSha256': value['backupSource']['sha256']}


def apply():
    before = json.loads((WORK / 'before.json').read_text())
    text = SOURCE.read_text()
    digest = hashlib.sha256(text.encode()).hexdigest()
    # Only the backup entrypoint is replaced. Check, watch, end, environment and timers are unchanged.
    old = '/usr/bin/python3 -I /opt/sikkerheit/tools/vps/backup.py --root /srv/sikkerheit-test --project sikkerheit-test --restic /opt/sikkerheit/bin/restic backup'
    if ('ExecStart=' + old) not in before['backupUnit']:
        raise ValueError('unexpected_original_backup_entrypoint')
    entrypoint = ('/usr/bin/python3 -I ' + REMOTE + '/backup_lock.py --source /opt/sikkerheit/tools/vps'
                  ' --root /srv/sikkerheit-test --project sikkerheit-test --restic /opt/sikkerheit/bin/restic backup')
    proposal = '[Service]\nExecStart=\nExecStart=' + entrypoint + '\n'
    private(WORK / 'proposed-dropin.conf', proposal.encode())
    code = readonly_prelude() + '\n' + f'''
import fcntl
import shutil
os.umask(0o077)
expected={before['backupSource']['sha256']!r}
if digest(Path('/opt/sikkerheit/tools/vps/backup.py'))!=expected:raise ValueError('backup_source_drift')
if run(['systemctl','cat',{UNIT!r}]).decode()!={before['backupUnit']!r}:raise ValueError('unit_drift')
current=snapshot()
if current['app']['imageId']!={IMAGE!r} or current['ready']['status']!=200:raise ValueError('app_drift')
artifact=Path({REMOTE!r});dropin=Path({DROPIN!r})
if artifact.exists() or dropin.exists():raise ValueError('repair_already_present')
with (ROOT/'.maintenance.lock').open('a') as lock:
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 artifact.mkdir(mode=0o700)
 (artifact/'backup-unit.before.private').write_text({before['backupUnit']!r})
 (artifact/'backup-source-identity.json').write_text(json.dumps({before['backupSource']!r}))
 (artifact/'backup_lock.py').write_text({text!r})
 if digest(artifact/'backup_lock.py')!={digest!r}:raise ValueError('repair_transfer_mismatch')
 dropin.parent.mkdir(mode=0o755,exist_ok=True)
 fd=os.open(dropin,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
 with os.fdopen(fd,'w') as out:out.write({proposal!r})
 run(['systemctl','daemon-reload'])
print(json.dumps({{'backupEntryPointUpdated':True,'backupSourceUnchanged':True,'timerChanged':False,
 'watchChanged':False,'appRestarted':False,'wrapperSha256':{digest!r}}}))
'''
    return remote(code, 'applied')


def backup_once():
    # Create the local intent before the remote mutation. An ambiguous disconnect is read back, never retried.
    private(WORK / 'single-backup-invocation.intent.json', json.dumps({'unit': UNIT, 'maximumInvocations': 1}).encode())
    code = f'''
import json,pathlib,subprocess,time
unit={UNIT!r};marker=pathlib.Path({REMOTE!r})/'backup-started.json'
if marker.exists():raise ValueError('backup_already_invoked')
marker.write_text(json.dumps({{'requestedAtUnix':time.time(),'maxInvocations':1}}))
r=subprocess.run(['systemctl','start',unit],capture_output=True,timeout=1500)
s=subprocess.run(['systemctl','show',unit,'--property=ActiveState,Result,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp'],capture_output=True,check=True,timeout=30)
status=json.loads(pathlib.Path('/srv/sikkerheit-test/backups/status.json').read_text())
print(json.dumps({{'startExitCode':r.returncode,'service':s.stdout.decode(),'backup':status}}))
'''
    return remote(code, 'single-backup', timeout=1600)


def compare():
    before, after = [json.loads((WORK / (n + '.json')).read_text()) for n in ['before', 'after']]
    b, a = before['snapshot'], after['snapshot']
    neighbors = lambda v: {k: x for k, x in v['containers'].items() if k != '/sikkerheit-test-app-1'}
    changes = {k: {'before': neighbors(b).get(k), 'after': neighbors(a).get(k)}
               for k in set(neighbors(b)) | set(neighbors(a)) if neighbors(b).get(k) != neighbors(a).get(k)}
    if changes:
        review_path = WORK / 'neighbor-change-review.json'
        if not review_path.exists() or json.loads(review_path.read_text())['changes'] != changes:
            raise ValueError('neighbor_state_changed_requires_exact_review')
    if b['protectedFileHashes'] != a['protectedFileHashes']: raise ValueError('protected_file_changed')
    if b['networks'] != a['networks'] or b['app'] != a['app']: raise ValueError('network_or_app_configuration_changed')
    if before['backupSource'] != after['backupSource']: raise ValueError('original_backup_source_changed')
    for field in ['organizationHash', 'policyHash']:
        if b['database'][field] != a['database'][field]: raise ValueError('m365_configuration_changed')
    preserved = {}
    for kind in ['runs', 'observations', 'assessments']:
        rows = {r['id']: r for r in after['data'][kind]}
        if any(rows.get(r['id']) != r for r in before['data'][kind]): raise ValueError('history_changed_' + kind)
        preserved[kind] = len(before['data'][kind])
    result = {'neighborsPreserved': len(neighbors(b)) - len(changes), 'neighborChanges': changes,
        'protectedConfigurationUnchanged': True,
        'originalBackupSourceUnchanged': True, 'candidate04Unchanged': True, 'assessmentEnabled': False,
        'scheduleUnchanged': True, 'historyRowsPreserved': preserved,
        'sameAppContainerId': b['containers']['/sikkerheit-test-app-1']['id'] == a['containers']['/sikkerheit-test-app-1']['id'],
        'backup': a['backup'], 'ready': a['ready']['status']}
    private(WORK / 'preservation.json', json.dumps(result, indent=2).encode())
    return result


if __name__ == '__main__':
    os.umask(0o077)
    WORK.mkdir(mode=0o700, exist_ok=True)
    mode = sys.argv[1]
    actions = {'before': lambda: capture('before'), 'apply': apply, 'backup': backup_once,
               'after': lambda: capture('after'), 'compare': compare}
    print(json.dumps(actions[mode]()))
