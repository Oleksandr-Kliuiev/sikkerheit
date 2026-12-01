"""Install the owner-approved storage pilot; never starts web/jobs or changes the shared proxy."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pilot_common import WORK, ROOT, AWS_BUCKET, B2_BUCKET, PREFIX, is_permanent, plan, private_json, private_write

SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']
PRIVATE_ROOT = '/srv/sikkerheit-test'
ARTIFACTS = '/srv/sikkerheit-test-artifacts/company-storage-pilot-20261022'
IMAGE = 'sikkerheit-vps:company-m365-pilot-20261021-candidate01'


def units():
    service = ('[Unit]\nRequires=docker.service\nAfter=docker.service\n[Service]\nType=oneshot\n'
               'User=root\nUMask=0077\nWorkingDirectory=/opt/sikkerheit\n'
               'Environment=SIKKERHEIT_IMAGE=' + IMAGE + '\n'
               'Environment=SIKKERHEIT_COMPOSE_OVERRIDE=/opt/sikkerheit/infra/vps/compose.hostinger-test.yml\n'
               'Environment=GOMAXPROCS=1\nNice=15\nIOSchedulingClass=idle\nCPUQuota=75%\nMemoryMax=768M\n'
               'StandardOutput=journal\nStandardError=journal\n')
    command = '/usr/bin/python3 -I /opt/sikkerheit/tools/vps/'
    root = ' --root ' + PRIVATE_ROOT
    return {
        'backup.service': service + 'TimeoutStartSec=30min\nExecStart=' + command + 'backup.py' + root
            + ' --project sikkerheit-test --restic /opt/sikkerheit/bin/restic backup\nExecStartPost='
            + command + 'check_backup.py' + root + '\n',
        'backup.timer': '[Unit]\nDescription=Sikkerheit pilot daily encrypted offsite backup\n[Timer]\n'
            'OnCalendar=*-*-* 02:00:00 UTC\nPersistent=true\nUnit=sikkerheit-company-pilot-backup.service\n'
            '[Install]\nWantedBy=timers.target\n',
        'watch.service': service + 'TimeoutStartSec=12min\nExecStart=' + command + 'pilot_watch.py' + root + '\n',
        'watch.timer': '[Unit]\nDescription=Sikkerheit pilot plan, capacity and backup watch\n[Timer]\n'
            'OnCalendar=*-*-* *:00/15:00 UTC\nPersistent=true\nUnit=sikkerheit-company-pilot-watch.service\n'
            '[Install]\nWantedBy=timers.target\n',
        'end.service': service + 'TimeoutStartSec=5min\nExecStart=' + command + 'pilot_watch.py' + root + ' --end\n',
        'end.timer': '[Unit]\nDescription=Stop only Sikkerheit pilot at its authorized deadline\n[Timer]\n'
            'OnCalendar=2026-11-05 08:37:31 UTC\nPersistent=true\nUnit=sikkerheit-company-pilot-end.service\n'
            '[Install]\nWantedBy=timers.target\n',
    }


REMOTE = r'''
import base64, hashlib, json, os, pathlib, subprocess, sys
os.umask(0o077)
payload=json.load(sys.stdin)
root=pathlib.Path('/srv/sikkerheit-test')
artifact=pathlib.Path('/srv/sikkerheit-test-artifacts/company-storage-pilot-20261022')
def write(path,data,mode=0o600,gid=0):
    if path.is_symlink() or any(p.is_symlink() for p in path.parents): raise ValueError('symlink_refused')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as out: out.write(data);out.flush();os.fsync(out.fileno())
    os.chown(path,0,gid);os.chmod(path,mode)
def run(args):
    return subprocess.run(args,capture_output=True,check=True,timeout=60).stdout
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
config=root/'config/appsettings.vps.json'
if payload['mode']=='configure':
    if digest(config)!='41420d17043fbf1a3e5b01cedfd2daa9024ab26debfaf1aafa881575e7c56b7e': raise ValueError('config_changed')
    value=json.loads(config.read_text())
    if value['Jobs']['Enabled'] is not False: raise ValueError('jobs_must_be_off')
    running=run(['docker','ps','--format','{{.Names}}']).decode().splitlines()
    if any(n=='sikkerheit-test-app-1' for n in running): raise ValueError('app_must_be_off')
    for rel,expected in payload['expected'].items():
        if digest(pathlib.Path('/opt/sikkerheit')/rel)!=expected: raise ValueError('source_changed')
    targets=[root/'backup-credentials'/n for n in payload['credentials']]
    runtime_targets=[root/'runtime-secrets'/n for n in payload['runtime']]
    for p in runtime_targets:
        if p.is_symlink() or (p.exists() and (p.stat().st_size!=0 or p.stat().st_uid!=0
                or p.stat().st_gid!=1654 or p.stat().st_mode&0o777!=0o440)):
            raise ValueError('runtime_placeholder_changed')
    targets += [pathlib.Path('/opt/sikkerheit')/n for n in payload['sources'] if n not in payload['expected']]
    if artifact.exists() or any(p.exists() or p.is_symlink() for p in targets): raise ValueError('existing_target_refused')
    artifact.mkdir(mode=0o700)
    write(artifact/'appsettings.before.json',config.read_bytes())
    for rel in payload['expected']:
        write(artifact/(pathlib.Path(rel).name+'.before'),(pathlib.Path('/opt/sikkerheit')/rel).read_bytes())
    for name,data in payload['credentials'].items(): write(root/'backup-credentials'/name,base64.b64decode(data))
    for name,data in payload['runtime'].items():
        target=root/'runtime-secrets'/name
        if target.exists():
            write(artifact/(name+'.empty-before'),target.read_bytes())
            temporary=target.with_suffix('.pilot-partial');write(temporary,base64.b64decode(data),0o440,1654);temporary.replace(target)
        else: write(target,base64.b64decode(data),0o440,1654)
    for rel,data in payload['sources'].items():
        path=pathlib.Path('/opt/sikkerheit')/rel
        if rel in payload['expected']:
            temporary=path.with_suffix('.pilot-partial');write(temporary,base64.b64decode(data));temporary.replace(path)
        else: write(path,base64.b64decode(data))
    value['SecurityLog']['S3'].update(payload['s3'])
    temporary=config.with_suffix('.pilot-partial')
    stat=config.stat();write(temporary,(json.dumps(value,indent=2)+'\n').encode(),stat.st_mode&0o777,stat.st_gid)
    temporary.replace(config)
    result={'configured':True,'webStarted':False,'jobsEnabled':False,'configSha256':digest(config),'recoveryCredentialsOnVps':False}
elif payload['mode']=='units':
    status=json.loads((root/'backups/status.json').read_text())
    if status.get('state')!='verified' or status.get('snapshotId')!=payload['snapshot']: raise ValueError('verified_snapshot_required')
    if not payload.get('independentRestorePassed'): raise ValueError('independent_restore_required')
    for name in payload['units']:
        if (pathlib.Path('/etc/systemd/system')/('sikkerheit-company-pilot-'+name)).exists(): raise ValueError('unit_exists')
    paths=[]
    for name,data in payload['units'].items():
        path=pathlib.Path('/etc/systemd/system')/('sikkerheit-company-pilot-'+name)
        write(path,data.encode(),0o644);paths.append(str(path))
    run(['systemd-analyze','verify',*paths])
    run(['systemctl','daemon-reload'])
    timers=['sikkerheit-company-pilot-'+n+'.timer' for n in ('backup','watch','end')]
    run(['systemctl','enable','--now',*timers])
    run(['systemctl','start','sikkerheit-company-pilot-watch.service'])
    result={'timersEnabled':timers,'webStarted':False,'snapshotId':payload['snapshot']}
else: raise ValueError('unsupported_mode')
write(artifact/(payload['mode']+'-result.json'),(json.dumps(result,indent=2)+'\n').encode())
print(json.dumps(result))
'''


def encode(value):
    return base64.b64encode(value).decode()


def configure():
    payload = {'mode': 'configure', 'credentials': {}, 'runtime': {}, 'sources': {}, 'expected': {}}
    for name, source in {'pilot-plan.json': WORK / 'pilot-plan.json', 'b2-writer.json': WORK / 'b2/writer.json',
                         'b2-monitor.json': WORK / 'b2/monitor.json', 'aws-monitor.json': WORK / 'aws/writer-credential.json'}.items():
        private_json(source)
        payload['credentials'][name] = encode(source.read_bytes())
    repository = 's3:https://s3.eu-central-003.backblazeb2.com/' + B2_BUCKET + '/' + PREFIX.rstrip('/')
    payload['credentials']['config.json'] = encode(json.dumps({'repository': repository, 'pilotGuard': True}).encode())
    writer = private_json(WORK / 'aws/writer-credential.json')
    for field in ('AccessKey', 'SecretKey'):
        source = 'AccessKeyId' if field == 'AccessKey' else 'SecretAccessKey'
        payload['runtime']['SecurityLog__S3__' + field] = encode(writer[source].encode())
    for name in ('backup.py', 'b2_preflight.py', 'pilot_common.py', 'pilot_b2.py', 'pilot_guard.py', 'pilot_watch.py'):
        rel = 'tools/vps/' + name
        payload['sources'][rel] = encode((ROOT / rel).read_bytes())
    payload['expected']['tools/vps/backup.py'] = hashlib.sha256(
        (WORK / 'server-before/tools/vps/backup.py').read_bytes()).hexdigest()
    payload['s3'] = {'Endpoint': 'https://s3.eu-north-1.amazonaws.com', 'Region': 'eu-north-1', 'Bucket': AWS_BUCKET}
    return payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['configure', 'units'])
    args = parser.parse_args()
    if is_permanent(plan()):
        # This one-shot installer creates a dated end timer; permanent operation is applied by pilot_permanent.py.
        raise ValueError('initial_install_refused_on_permanent_plan')
    if args.mode == 'configure':
        payload = configure()
    else:
        recovery = private_json(WORK / 'recovery/offline-result.json')
        if not recovery.get('independentRestorePassed'):
            raise ValueError('independent_restore_required')
        payload = {'mode': 'units', 'snapshot': recovery['snapshotId'], 'independentRestorePassed': True, 'units': units()}
    import shlex
    result = subprocess.run([*SSH, 'python3 -c ' + shlex.quote(REMOTE)], input=json.dumps(payload).encode(),
                            capture_output=True, timeout=180, check=False)
    if result.returncode:
        private_write(WORK / (args.mode + '-private-error.json'), {'exitCode': result.returncode,
                      'stderr': result.stderr.decode(errors='replace')[-4096:]})
        raise ValueError('remote_install_stopped_inspect_private_result')
    value = json.loads(result.stdout)
    private_write(WORK / (args.mode + '-result.json'), value)
    print(json.dumps(value))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(json.dumps({'stopped': True, 'errorType': type(error).__name__}))
        raise SystemExit(1)
