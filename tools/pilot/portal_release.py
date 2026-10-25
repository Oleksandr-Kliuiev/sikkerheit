"""Freeze, verify and deploy candidate07 (portal redesign and overview API, migration 0010); private evidence only.

Modes run in this order: preflight (read-only on the VPS), source, freeze, build, export (all local), then upload, deploy
and final, which change the VPS and run only with the owner's explicit consent. Attempt 1 applied 0010 and returned
candidate06; retry01 reuses the frozen bundle with its own target directory and evidence names.
"""
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

ROOT=Path(__file__).resolve().parents[2]
WORK=ROOT/'.dev/portal-candidate07-20261025/backend'
TARGET='/srv/sikkerheit-test-artifacts/portal-v1-20261025-retry01'
ATTEMPT='-retry01'
BASE='sikkerheit-vps:linux-v1-20261024-candidate06'
BASE_ID='sha256:3c7f87b1f62604a2510dddd75e88018290f2fabfd88e86f57750f063e08fa72b'
TAG='sikkerheit-vps:portal-v1-20261025-candidate07'
MIGRATION='0010_portal_overview.sql'
SSH=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','vardahei-vps']


def previous_source():
    """The frozen source of candidate06 (main checkout's .dev, also when this runs from a worktree)."""
    for root in [ROOT,*ROOT.parents]:
        path=root/'.dev/linux-agent-20261024/backend/source'
        if path.is_dir():return path
    raise FileNotFoundError('Frozen candidate06 source not found')


def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


def save(name,value):
    p=WORK/(name+'.json')
    with p.open('x') as f:json.dump(value,f,indent=2)


def run(args,phase,cwd=ROOT,timeout=300):
    r=subprocess.run(args,cwd=cwd,capture_output=True,timeout=timeout)
    (WORK/(phase+'.stdout.private')).write_bytes(r.stdout);(WORK/(phase+'.stderr.private')).write_bytes(r.stderr)
    if r.returncode:raise RuntimeError('Phase failed: '+phase+'; inspect private evidence')
    return r.stdout


def preflight():
    spec=importlib.util.spec_from_file_location('v2_preflight',ROOT/'tools/pilot/macos_vps_preflight.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    r=subprocess.run([*SSH,'python3 -'],input=module.REMOTE.encode(),capture_output=True,timeout=150)
    (WORK/('preflight'+ATTEMPT+'.stderr.private')).write_bytes(r.stderr)
    if r.returncode:raise RuntimeError('Read-only preflight failed')
    value=json.loads(r.stdout);save('preflight'+ATTEMPT,value)
    # Attempt 1 left the expand-only 0010 applied under candidate06.
    assert value['app']['imageId']==BASE_ID and len(value['database']['migrations'])==10 and value['database']['migrations'][-1]==MIGRATION
    assert value['app']['environment']['Jobs__Enabled']=='true' and value['app']['environment']['Jobs__SchedulerEnabled']=='true'
    print(json.dumps({'readOnly':True,'image':BASE_ID,'migrations':10,'organizations':len(value['database']['organizations']),
        'backupState':value['backup'].get('state'),'ready':value['readyByHost']}))


def source():
    spec=importlib.util.spec_from_file_location('source_candidate',ROOT/'tools/pilot/source_candidate.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    value=module.prepare(WORK/'source-candidate.tar.gz');save('source',value);print(json.dumps(value))


def freeze():
    source=WORK/'source';source.mkdir()
    with tarfile.open(WORK/'source-candidate.tar.gz') as archive:archive.extractall(source,filter='data')
    manifest=json.loads((source/'source-manifest.json').read_text())
    for item in manifest['files']:assert sha(source/item['path'])==item['sha256']
    previous=previous_source()
    # No new production dependency: the lock files of the service and the portal are those of candidate06.
    for rel in ['src/Sikkerheit.Host/packages.lock.json','src/Sikkerheit.Contracts/packages.lock.json','src/Portal/package-lock.json','Directory.Packages.props']:
        if sha(source/rel)!=sha(previous/rel):raise ValueError('Dependency drift: '+rel)
    for rel in (source/'src/Sikkerheit.Host/Data/Migrations').glob('000[1-9]*.sql'):
        if sha(rel)!=sha(previous/rel.relative_to(source)):raise ValueError('Historical migration changed: '+rel.name)
    migrations=sorted(p.name for p in (source/'src/Sikkerheit.Host/Data/Migrations').glob('*.sql'))
    if migrations[-1]!=MIGRATION or len(migrations)!=10:raise ValueError('Expected exactly one new migration '+MIGRATION)
    (source/'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    (source/'src/Portal/node_modules').symlink_to(ROOT/'src/Portal/node_modules',target_is_directory=True)
    save('freeze',{'sourceManifestSha256':sha(source/'source-manifest.json'),'dependenciesUnchanged':True,
        'historicalMigrationsUnchanged':True,'newMigration':MIGRATION})
    print('Frozen source verified; dependency locks and migrations 0001–0009 unchanged, one new migration '+MIGRATION+'.')


def build():
    source=WORK/'source';portal=source/'src/Portal';node='/Users/oleksandr/.local/opt/node24/bin/node'
    run([node,str(portal/'node_modules/typescript/bin/tsc'),'--noEmit'],'typecheck',portal)
    run([node,str(portal/'node_modules/vite/bin/vite.js'),'build'],'portal-build',portal)
    dotnet='/Users/oleksandr/.dotnet/dotnet';project=source/'src/Sikkerheit.Host/Sikkerheit.Host.csproj'
    run([dotnet,'restore',str(project),'--locked-mode','--configfile',str(source/'NuGet.Config'),'--disable-build-servers','-m:1'],'offline-restore')
    run([dotnet,'publish',str(project),'--no-restore','-c','Release','-p:UseAppHost=false','--disable-build-servers','-m:1','-o',str(WORK/'publish'),'-v:q'],'publish')
    image=json.loads(run(['docker','image','inspect',BASE],'base-inspect'))[0]
    assert image['Id']==BASE_ID and image['Architecture']=='amd64'
    context=WORK/'image';context.mkdir()
    for name in ['Sikkerheit.Host.dll','Sikkerheit.Contracts.dll']:shutil.copyfile(WORK/'publish'/name,context/name)
    shutil.copytree(source/'src/Sikkerheit.Host/wwwroot',context/'wwwroot')
    (context/'Dockerfile').write_text('FROM '+BASE+'\nUSER 0\nRUN rm -rf /app/wwwroot\nCOPY --chmod=0444 *.dll /app/\nCOPY --chmod=0555 wwwroot /app/wwwroot/\nUSER 1654:1654\n')
    run(['docker','build','--network=none','--pull=false','--platform=linux/amd64','-t',TAG,str(context)],'image-build',timeout=300)
    new=json.loads(run(['docker','image','inspect',TAG],'image-inspect'))[0]
    save('image',{'image':TAG,'imageId':new['Id'],'previousImageId':BASE_ID,'hostAssemblySha256':sha(context/'Sikkerheit.Host.dll'),
        'contractsAssemblySha256':sha(context/'Sikkerheit.Contracts.dll'),'sourceManifestSha256':sha(source/'source-manifest.json'),
        'migration':MIGRATION,'migrationSha256':sha(source/'src/Sikkerheit.Host/Data/Migrations'/MIGRATION)})
    print(json.dumps({'built':True,'image':new['Id'],'architecture':new['Architecture']}))


def export():
    path=WORK/'image-candidate.tar.gz'
    with path.open('xb') as raw,gzip.GzipFile(fileobj=raw,mode='wb',filename='',mtime=0) as zipped:
        p=subprocess.Popen(['docker','save',TAG],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        while block:=p.stdout.read(1024*1024):zipped.write(block)
        errors=p.stderr.read()
        if p.wait():raise RuntimeError('Image export failed: '+errors.decode()[:100])
    identity=json.loads((WORK/'image.json').read_text());identity['artifacts']={p.name:sha(p) for p in [path,WORK/'source-candidate.tar.gz']}
    save('identity',identity)
    with tarfile.open(WORK/'deployment.tar','x') as out:
        for name in ['identity.json','image-candidate.tar.gz','source-candidate.tar.gz']:out.add(WORK/name,arcname=name,recursive=False)
    save('bundle',{'sha256':sha(WORK/'deployment.tar'),'bytes':(WORK/'deployment.tar').stat().st_size})
    print(json.dumps({'exported':True,'bytes':(WORK/'deployment.tar').stat().st_size}))


def upload():
    run([*SSH,'umask 077; mkdir '+TARGET],'create-target'+ATTEMPT)
    run(['scp','-q',str(WORK/'deployment.tar'),str(ROOT/'tools/pilot/portal_release_remote.py'),'vardahei-vps:'+TARGET+'/'],'upload'+ATTEMPT,timeout=300)
    print('Frozen artifacts uploaded; running services unchanged.')


def remote(mode):
    value=json.loads(run([*SSH,'python3 -I '+TARGET+'/portal_release_remote.py '+mode],mode+ATTEMPT,timeout=600))
    save(mode+ATTEMPT,value);print(json.dumps(value))


if __name__=='__main__':
    os.umask(0o077);WORK.mkdir(parents=True,exist_ok=True);mode=sys.argv[1]
    actions={'preflight':preflight,'source':source,'freeze':freeze,'build':build,'export':export,'upload':upload}
    if mode in actions:actions[mode]()
    elif mode in ['deploy','final']:remote(mode)
    else:raise ValueError('Unknown mode')
