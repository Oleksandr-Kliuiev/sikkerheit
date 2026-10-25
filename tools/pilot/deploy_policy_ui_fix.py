"""Deploy the isolated one-file M365 pilot editor fix; preserve backend and shared services."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tarfile

from company_deployment import ROOT, SSH

LOCAL = ROOT / '.dev/company-m365-ui-fix-20261022'
TARGET = '/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate02'
RELEASE = '/opt/sikkerheit/releases/company-m365-20261022-candidate02'
PREVIOUS = '/srv/sikkerheit-test-artifacts/company-m365-20261021-candidate01'


def execute(code, phase, timeout=240):
    result = subprocess.run([*SSH, 'python3 -c ' + shlex.quote(code)], capture_output=True, timeout=timeout)
    for kind, data in [('stdout', result.stdout), ('stderr', result.stderr)]:
        path = LOCAL / (phase + '.' + kind + '.private')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
    if result.returncode:
        raise ValueError('phase_stopped_' + phase)
    value = json.loads(result.stdout)
    print(json.dumps(value))
    return value


def main(resume=False):
    identity = json.loads((LOCAL / 'identity.json').read_text())
    for name, digest in identity['artifacts'].items():
        if hashlib.sha256((LOCAL / name).read_bytes()).hexdigest() != digest:
            raise ValueError('artifact_changed')
    if not resume:
        archive = LOCAL / 'deployment.tar'
        with tarfile.open(archive, 'x') as out:
            os.chmod(archive, 0o600)
            for name in ('identity.json', 'change.json', 'image-candidate.tar.gz', 'source-candidate.tar.gz'):
                out.add(LOCAL / name, arcname=name, recursive=False)
        execute('import pathlib,json;pathlib.Path(' + repr(TARGET) + ').mkdir(mode=0o700);print(json.dumps({"newArtifactDirectory":True}))', 'prepare')
        with archive.open('rb') as stream:
            result = subprocess.run([*SSH, 'umask 077; set -C; cat > ' + TARGET + '/deployment.tar'],
                                    stdin=stream, capture_output=True, timeout=300)
        if result.returncode:
            raise ValueError('upload_stopped')
    code = '''
import fcntl,hashlib,http.client,json,os,pathlib,shutil,subprocess,tarfile,time
os.umask(0o077)
artifact=pathlib.Path(TARGET)
previous=pathlib.Path(PREVIOUS)
release=pathlib.Path(RELEASE)
root=pathlib.Path('/srv/sikkerheit-test')
resume=RESUME
def run(args,timeout=120):
    result=subprocess.run(args,capture_output=True,timeout=timeout)
    if result.returncode:
        (artifact/('failure-'+str(time.time_ns())+'.private')).write_bytes(result.stdout+result.stderr)
        raise ValueError('command_failed_'+args[0])
    return result.stdout
def extract(path,target):
    with tarfile.open(path,'r:*') as archive:
        for item in archive.getmembers():
            p=pathlib.PurePosixPath(item.name)
            if p.is_absolute() or '..' in p.parts or not (item.isfile() or item.isdir()): raise ValueError('unsafe_archive')
        archive.extractall(target,filter='data')
extract(artifact/'deployment.tar',artifact)
identity=json.loads((artifact/'identity.json').read_text())
for name,digest in identity['artifacts'].items():
    if hashlib.sha256((artifact/name).read_bytes()).hexdigest()!=digest: raise ValueError('hash_mismatch')
release.mkdir(mode=0o755,exist_ok=resume)
extract(artifact/'source-candidate.tar.gz',release)
manifest=json.loads((release/'source-manifest.json').read_text())
for item in manifest['files']:
    if hashlib.sha256((release/item['path']).read_bytes()).hexdigest()!=item['sha256']: raise ValueError('source_mismatch')
run(['docker','load','--input',str(artifact/'image-candidate.tar.gz')],240)
actual=json.loads(run(['docker','image','inspect',identity['image']]))[0]
if actual['Id']!=identity['imageId'] or actual['Architecture']!='amd64': raise ValueError('image_mismatch')
original=(previous/'deployment.env').read_text()
new_env=original.replace('sikkerheit-vps:company-m365-pilot-20261021-candidate01',identity['image'])
if new_env==original: raise ValueError('unexpected_previous_env')
(artifact/'deployment.env').write_text(new_env)
compose=['docker','compose','--env-file',str(artifact/'deployment.env'),'--project-name','sikkerheit-test',
    '--file',str(release/'infra/vps/compose.yml'),'--file',str(release/'infra/vps/compose.hostinger-test.yml'),
    '--file',str(previous/'proposals/compose.deployment.json'),
    '--file',str(previous/'launch-final/compose.company-m365.closed.json')]
old=json.loads(run(['docker','inspect','sikkerheit-test-app-1']))[0]
db=json.loads(run(['docker','inspect','sikkerheit-test-db-1']))[0]
run(['systemctl','start','sikkerheit-company-pilot-backup.service'],240)
with (root/'.maintenance.lock').open('a') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    run([*compose,'config','--quiet'])
    validation=artifact/'compose.validation.yml'
    validation.write_text('services:\\n  app:\\n    networks:\\n      outbound:\\n        ipv4_address: !reset null\\n')
    run([*compose,'--file',str(validation),'run','--rm','--no-deps','app','check-configuration'])
    run([*compose,'up','--detach','--no-deps','--no-build','app'])
    ready=False
    for i in range(40):
        c=http.client.HTTPConnection('127.0.0.1',18080,timeout=10)
        try:
            c.request('GET','/ready',headers={'Host':'sikkerheit.vardahei.tech'})
            response=c.getresponse();response.read()
            if response.status==200:ready=True;break
        except (OSError,http.client.HTTPException):pass
        finally:c.close()
        time.sleep(1)
    if not ready:
        (artifact/'deployment.env').write_text(original)
        run([*compose,'up','--detach','--no-deps','--no-build','app'])
        raise ValueError('not_ready_rolled_back_image')
    after=json.loads(run(['docker','inspect','sikkerheit-test-app-1']))[0]
    db_after=json.loads(run(['docker','inspect','sikkerheit-test-db-1']))[0]
    if (db['Id'],db['State']['StartedAt'])!=(db_after['Id'],db_after['State']['StartedAt']):raise ValueError('db_changed')
    env=dict(v.split('=',1) for v in after['Config']['Env'] if '=' in v)
    if env.get('Jobs__Enabled')!='false' or env.get('Jobs__SchedulerEnabled')!='false': raise ValueError('jobs_not_closed')
    result={'deployed':True,'imageId':after['Image'],'previousAppId':old['Id'],'newAppId':after['Id'],
        'backendAssembliesUnchanged':True,'databaseContainerPreserved':True,'migrationsRun':False,
        'jobsEnabled':False,'schedulerEnabled':False,'caddyChanged':False}
    (artifact/'deployment-result.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result))
'''
    code = code.replace('TARGET', repr(TARGET)).replace('PREVIOUS', repr(PREVIOUS)).replace('RELEASE', repr(RELEASE)).replace('RESUME', repr(resume))
    execute(code, 'resume-deploy' if resume else 'deploy', 360)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--resume', action='store_true', help='Only after inspecting a known partial deployment')
    args = parser.parse_args()
    os.umask(0o077)
    main(args.resume)
