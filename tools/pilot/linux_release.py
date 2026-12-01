"""Freeze, verify and deploy the requested Linux VPS extension; private evidence only."""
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
WORK=ROOT/'.dev/linux-agent-20261024/backend'
TARGET='/srv/sikkerheit-test-artifacts/linux-v1-20261024'
BASE='sikkerheit-vps:macos-v2-20261024-candidate05'
BASE_ID='sha256:289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412'
TAG='sikkerheit-vps:linux-v1-20261024-candidate06'
SSH=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','vardahei-vps']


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
    (WORK/'preflight.stderr.private').write_bytes(r.stderr)
    if r.returncode:raise RuntimeError('Read-only preflight failed')
    value=json.loads(r.stdout);save('preflight',value)
    assert value['app']['imageId']==BASE_ID and len(value['database']['migrations'])==8
    assert value['app']['environment']['Jobs__Enabled']=='true' and value['app']['environment']['Jobs__SchedulerEnabled']=='true'
    print(json.dumps({'readOnly':True,'image':BASE_ID,'migrations':8,'organizations':len(value['database']['organizations']),
        'backupState':value['backup'].get('state'),'ready':value['readyByHost']}))


def freeze():
    source=WORK/'source';source.mkdir()
    with tarfile.open(WORK/'source-candidate.tar.gz') as archive:archive.extractall(source,filter='data')
    manifest=json.loads((source/'source-manifest.json').read_text())
    for item in manifest['files']:assert sha(source/item['path'])==item['sha256']
    previous=ROOT/'.dev/macos-vps-v2-20261024/source'
    for rel in ['src/Sikkerheit.Host/packages.lock.json','src/Sikkerheit.Contracts/packages.lock.json','src/Portal/package-lock.json','Directory.Packages.props']:
        if sha(source/rel)!=sha(previous/rel):
            # A self-contained native probe can add an empty RID target to a shared project's lock file.
            if not rel.endswith('packages.lock.json'): raise ValueError('Dependency drift: '+rel)
            old=json.loads((previous/rel).read_text());current=json.loads((source/rel).read_text())
            for key in set(current['dependencies'])-set(old['dependencies']):
                if key not in ('net10.0/linux-x64','net10.0/linux-arm64') or current['dependencies'][key]:
                    raise ValueError('New production dependency: '+rel)
                del current['dependencies'][key]
            if current!=old: raise ValueError('Dependency drift: '+rel)
    for rel in (source/'src/Sikkerheit.Host/Data/Migrations').glob('000[1-8]*.sql'):
        if sha(rel)!=sha(previous/rel.relative_to(source)):raise ValueError('Historical migration changed')
    (source/'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    (source/'src/Portal/node_modules').symlink_to(ROOT/'src/Portal/node_modules',target_is_directory=True)
    save('freeze',{'sourceManifestSha256':sha(source/'source-manifest.json'),'dependenciesUnchanged':True,'historicalMigrationsUnchanged':True})
    print('Frozen source verified; dependency locks and migrations 0001–0008 unchanged.')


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
        'migrationSha256':sha(source/'src/Sikkerheit.Host/Data/Migrations/0009_linux_devices.sql')})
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
    run([*SSH,'umask 077; mkdir '+TARGET],'create-target')
    run(['scp','-q',str(WORK/'deployment.tar'),str(ROOT/'tools/pilot/linux_release_remote.py'),'vardahei-vps:'+TARGET+'/'],'upload',timeout=300)
    print('Frozen artifacts uploaded; running services unchanged.')


def remote(mode):
    value=json.loads(run([*SSH,'python3 -I '+TARGET+'/linux_release_remote.py '+mode],mode,timeout=600))
    save(mode,value);print(json.dumps(value))


if __name__=='__main__':
    os.umask(0o077);mode=sys.argv[1]
    actions={'preflight':preflight,'freeze':freeze,'build':build,'export':export,'upload':upload}
    if mode in actions:actions[mode]()
    elif mode in ['deploy','final']:remote(mode)
    else:raise ValueError('Unknown mode')
