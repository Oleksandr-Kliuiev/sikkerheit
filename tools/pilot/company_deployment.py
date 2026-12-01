"""Execute the approved fixed M365 VPS candidate in closed mode, with private evidence and no shared-service recreation."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import tarfile
import time

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/company-m365-deploy-live-20261022'
CANDIDATE = ROOT / '.dev/company-m365-pilot-20261021'
PROPOSALS = ROOT / 'infra/vps/plans/company-m365-20261022'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']
ARTIFACT = '/srv/sikkerheit-test-artifacts/company-m365-20261021-candidate01'
RELEASE = '/opt/sikkerheit/releases/company-m365-20261021-candidate01'
IMAGE = 'sikkerheit-vps:company-m365-pilot-20261021-candidate01'
IMAGE_ID = 'sha256:d278be1d65b94496ab221d20292369de8f615b17244763c7565f5a5dc099a1ac'


def private(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(data)


def remote(code, phase, timeout=180):
    if (WORK / (phase + '.stdout.private')).exists():
        phase += '-attempt-' + str(time.time_ns())
    result = subprocess.run([*SSH, 'python3 -c ' + shlex.quote(code)], capture_output=True, timeout=timeout)
    private(WORK / (phase + '.stdout.private'), result.stdout)
    private(WORK / (phase + '.stderr.private'), result.stderr)
    if result.returncode:
        raise ValueError(phase + '_stopped_inspect_private_evidence')
    value = json.loads(result.stdout)
    print(json.dumps(value))
    return value


PRELUDE = '''
import hashlib,http.client,ipaddress,json,os,pathlib,subprocess,tarfile,time
os.umask(0o077)
artifact=pathlib.Path(''' + repr(ARTIFACT) + ''')
release=pathlib.Path(''' + repr(RELEASE) + ''')
root=pathlib.Path('/srv/sikkerheit-test')
image=''' + repr(IMAGE) + '''
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def run(args,timeout=120):
    completed=subprocess.run(args,capture_output=True,timeout=timeout)
    if completed.returncode:
        name='operation-'+str(time.time_ns())
        (artifact/(name+'.stdout.private')).write_bytes(completed.stdout)
        (artifact/(name+'.stderr.private')).write_bytes(completed.stderr)
        raise ValueError('command_failed_'+args[0])
    return completed.stdout
def dcp(*args):
    return run(['docker','compose','--env-file',str(artifact/'deployment.env'),'--project-name','sikkerheit-test',
        '--file',str(release/'infra/vps/compose.yml'),'--file',str(release/'infra/vps/compose.hostinger-test.yml'),
        '--file',str(artifact/'proposals/compose.deployment.json'),
        '--file',str(artifact/'launch-final/compose.company-m365.closed.json'),*args],timeout=240)
def request(path):
    c=http.client.HTTPConnection('127.0.0.1',18080,timeout=30)
    try:
        c.request('GET',path,headers={'Host':'sikkerheit.vardahei.tech'})
        response=c.getresponse();response.read(1024*1024);return response.status
    finally: c.close()
'''


def transfer():
    proposal = json.loads((PROPOSALS / 'baseline-and-proposal.json').read_text())
    expected = {'image-candidate.tar.gz': proposal['deployment']['imageArchiveSha256'],
                'source-candidate.tar.gz': proposal['deployment']['sourceArchiveSha256']}
    for name, digest in expected.items():
        if hashlib.sha256((CANDIDATE / name).read_bytes()).hexdigest() != digest:
            raise ValueError('local_artifact_hash_mismatch')
    if hashlib.sha256((CANDIDATE / 'launch-final/bundle-manifest.json').read_bytes()).hexdigest() != proposal['deployment']['bundleManifestSha256']:
        raise ValueError('bundle_manifest_mismatch')
    for item in json.loads((CANDIDATE / 'launch-final/bundle-manifest.json').read_text())['files']:
        if hashlib.sha256((CANDIDATE / 'launch-final' / item['path']).read_bytes()).hexdigest() != item['sha256']:
            raise ValueError('bundle_input_mismatch')
    archive_path = WORK / 'public-deployment-inputs.tar'
    with archive_path.open('xb') as output, tarfile.open(fileobj=output, mode='w') as archive:
        os.chmod(archive_path, 0o600)
        for name in ('image-candidate.tar.gz', 'source-candidate.tar.gz', 'service.cdx.json', 'candidate-checksums.json'):
            archive.add(CANDIDATE / name, arcname=name, recursive=False)
        archive.add(CANDIDATE / 'launch-final', arcname='launch-final')
        archive.add(PROPOSALS, arcname='proposals')
        info = tarfile.TarInfo('deployment.env')
        data = (PROPOSALS / 'deployment.env.example').read_bytes()
        info.size, info.mode = len(data), 0o600
        archive.addfile(info, io.BytesIO(data))
    remote(PRELUDE + '''
if artifact.exists() or release.exists(): raise ValueError('existing_release_refused')
artifact.mkdir(mode=0o700,parents=True)
print(json.dumps({'artifactDirectoryCreated':True,'sharedServicesChanged':False}))
''', 'prepare')
    with archive_path.open('rb') as stream:
        completed = subprocess.run([*SSH, 'umask 077; set -C; cat > ' + ARTIFACT + '/public-inputs.tar'],
                                   stdin=stream, capture_output=True, timeout=300)
    if completed.returncode:
        raise ValueError('upload_failed_no_retry')
    private(WORK / 'transfer-result.json', json.dumps({'uploaded': True, 'bytes': archive_path.stat().st_size}).encode())
    remote(PRELUDE + '''
def safe_extract(archive,target):
    for item in archive.getmembers():
        p=pathlib.PurePosixPath(item.name)
        if p.is_absolute() or '..' in p.parts or not(item.isfile() or item.isdir()): raise ValueError('unsafe_archive')
    archive.extractall(target,filter='data')
with tarfile.open(artifact/'public-inputs.tar','r:') as archive: safe_extract(archive,artifact)
proposal=json.loads((artifact/'proposals/baseline-and-proposal.json').read_text())
for name,expected in [('image-candidate.tar.gz',proposal['deployment']['imageArchiveSha256']),('source-candidate.tar.gz',proposal['deployment']['sourceArchiveSha256'])]:
    if digest(artifact/name)!=expected: raise ValueError('uploaded_hash_mismatch')
if digest(artifact/'launch-final/bundle-manifest.json')!=proposal['deployment']['bundleManifestSha256']: raise ValueError('bundle_mismatch')
for entry in json.loads((artifact/'launch-final/bundle-manifest.json').read_text())['files']:
    if digest(artifact/'launch-final'/entry['path'])!=entry['sha256']: raise ValueError('bundle_file_mismatch')
release.mkdir(mode=0o755,parents=True)
with tarfile.open(artifact/'source-candidate.tar.gz','r:gz') as archive: safe_extract(archive,release)
manifest=json.loads((release/'source-manifest.json').read_text())
for entry in manifest['files']:
    if digest(release/entry['path'])!=entry['sha256']: raise ValueError('source_file_mismatch')
run(['docker','load','--input',str(artifact/'image-candidate.tar.gz')],timeout=240)
identity=json.loads(run(['docker','image','inspect',image]))[0]
if identity['Id']!=''' + repr(IMAGE_ID) + ''' or identity['Architecture']!='amd64' or identity['Os']!='linux': raise ValueError('image_identity_mismatch')
print(json.dumps({'artifactsVerified':True,'sourceFiles':len(manifest['files']),'imageId':identity['Id'],'appStarted':False}))
''', 'transfer', 300)


def bootstrap():
    return remote(PRELUDE + '''
config=json.loads((root/'config/appsettings.vps.json').read_text())
if config['Jobs']['Enabled'] is not False or config['Database']['MigrateOnStart'] is not False: raise ValueError('closed_configuration_required')
if config['Hosting']['PortalHosts']!=['sikkerheit.vardahei.tech'] or config['Hosting']['KnownProxies']!=['172.30.42.2']: raise ValueError('host_proxy_mismatch')
if config['Hosting']['AgentHosts']!=['disabled.invalid']: raise ValueError('agent_must_stay_closed')
if config['SecurityLog']['S3']['Bucket']!='sikkerheit-company-pilot-journal-20261022-926804199556': raise ValueError('journal_target_mismatch')
status=json.loads((root/'backups/status.json').read_text())
from datetime import datetime,timezone
age=(datetime.now(timezone.utc)-datetime.fromisoformat(status['at'])).total_seconds()
if status['state']!='verified' or not 0<=age<=26*3600: raise ValueError('healthy_backup_required')
networks=json.loads(run(['docker','network','inspect',*run(['docker','network','ls','-q']).decode().split()]))
planned=ipaddress.ip_network('172.30.42.0/24')
for n in networks:
    for item in n['IPAM']['Config'] or []:
        if 'Subnet' in item and ipaddress.ip_network(item['Subnet']).version==4 and planned.overlaps(ipaddress.ip_network(item['Subnet'])):
            raise ValueError('network_conflict')
db=json.loads(run(['docker','inspect','sikkerheit-test-db-1']))[0]
before=(db['Id'],db['State']['StartedAt'])
dcp('config','--quiet')
(artifact/'closed.compose.private.json').write_bytes(dcp('config','--format','json'))
dcp('run','--rm','--no-deps','app','check-configuration')
dcp('run','--rm','--no-deps','migrate')
dcp('up','--detach','--no-deps','--no-build','app')
ready=False
for attempt in range(30):
    try:
        if request('/ready')==200: ready=True;break
    except (OSError,http.client.HTTPException): pass
    time.sleep(2)
if not ready: raise ValueError('backend_not_ready')
after=json.loads(run(['docker','inspect','sikkerheit-test-db-1']))[0]
if before!=(after['Id'],after['State']['StartedAt']): raise ValueError('db_container_changed')
app=json.loads(run(['docker','inspect','sikkerheit-test-app-1']))[0]
env=dict(v.split('=',1) for v in app['Config']['Env'] if '=' in v)
if env['Jobs__Enabled']!='false' or env['Jobs__SchedulerEnabled']!='false': raise ValueError('jobs_not_closed')
network=json.loads(run(['docker','network','inspect','sikkerheit-test_outbound']))[0]
if network['IPAM']['Config'][0]['Subnet']!='172.30.42.0/24': raise ValueError('unexpected_network')
if app['NetworkSettings']['Networks']['sikkerheit-test_outbound']['IPAddress']!='172.30.42.3': raise ValueError('app_ip_mismatch')
print(json.dumps({'backendReady':True,'health':request('/health'),'jobsEnabled':False,'schedulerEnabled':False,
    'dbContainerPreserved':True,'appId':app['Id'],'imageId':app['Image'],'backupSnapshotBeforeMigration':status['snapshotId']}))
''', 'bootstrap', 360)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['transfer', 'bootstrap'])
    args = parser.parse_args()
    os.umask(0o077)
    try:
        transfer() if args.phase == 'transfer' else bootstrap()
    except Exception as error:
        print(json.dumps({'stopped': True, 'errorType': type(error).__name__,
                          'reason': str(error) if isinstance(error, ValueError) else 'operation_failed'}))
        raise SystemExit(1)
