"""Freeze selected report/portal changes over exact candidate11, build and deploy candidate12; no migration.

Modes run in this order: preflight (read-only on the VPS), source, freeze, build, export (all local), then upload, deploy
and final, which change the VPS and run only with the owner's explicit consent; rollback (back to candidate11) likewise.
Only Host/Contracts assemblies, their symbols and the compiled portal replace files in the base image.
"""
import gzip
import io
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import time

ROOT=Path(__file__).resolve().parents[2]
# Evidence lives in the main checkout's .dev, which outlives a temporary worktree.
MAIN=next(p for p in [ROOT,*ROOT.parents] if (p/'.git').is_dir())
WORK=MAIN/'.dev/report-delivery-deploy-20261027-retry01'
PREVIOUS=MAIN/'.dev/print-fix-candidate11-20261026/backend'
TARGET='/srv/sikkerheit-test-artifacts/report-delivery-20261027-c12r1'
ATTEMPT=''
BASE='sikkerheit-vps:print-fix-20261026-candidate11'
BASE_ID='sha256:432e254854f9258561eb2bae795ad2d259e5f2e26951777cdf9bb68f76fe8732'
TAG='sikkerheit-vps:report-delivery-20261027-candidate12r1'
MIGRATION='0010_portal_overview.sql'
# Every other source byte comes from the recorded candidate11 archive, not the dirty working tree.
OVERLAY=(
 'src/Sikkerheit.Host/Reports/ReportEndpoints.cs', 'src/Sikkerheit.Host/Reports/ReportHtml.cs',
 'src/Sikkerheit.Host/Reports/ReportCsv.cs', 'src/Sikkerheit.Host/Reports/ReportTexts.cs',
 'src/Sikkerheit.Host/Reports/ReportExecutiveSummary.cs', 'src/Sikkerheit.Host/Reports/ReportHtml.Executive.cs',
 'src/Sikkerheit.Host/Platform/SecurityHeaders.cs', 'src/Sikkerheit.Contracts/Catalog.g.cs',
 'development-package/specs/openapi.json', 'development-package/specs/invariants.json',
 'src/Portal/src/api/hooks.ts', 'src/Portal/src/api/schema.d.ts',
 'src/Portal/src/pages/organization/Overview.tsx', 'src/Portal/src/components/ReportDownload.tsx',
 'src/Portal/src/lib/report-print.ts', 'src/Portal/src/styles/vardahei.css',
 'tools/pilot/report_delivery_release.py', 'tools/pilot/report_delivery_release_remote.py')
SSH=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','vardahei-vps']

# Read-only: the candidate's paths on the VPS are free and the company operator still runs candidate11.
TARGETS=r'''
import json,os,re,shutil,subprocess
from pathlib import Path
def out(args):return subprocess.run(args,capture_output=True,text=True,timeout=30).stdout.strip()
paths={'target':'/srv/sikkerheit-test-artifacts/report-delivery-20261027-c12r1','release':'/opt/sikkerheit/releases/report-delivery-20261027-candidate12r1',
 'escrow':'/srv/sikkerheit-test/offline-material/report-delivery-20261027-retry01'}
control=Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation/control.py').read_text()
context=json.loads(Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation/context.json').read_text())
docker=out(['docker','info','--format','{{.DockerRootDir}}'])
print(json.dumps({'absent':{k:not os.path.lexists(v) for k,v in paths.items()},'operatorImage':re.findall("IMAGE='([^']+)'",control),
 'operatorStopAt':context.get('stopAt'),
 'operatorCompanyScope':'sql=scope_company_sql(sql,ORG)' in control,
 'rollbackUnits':out(['systemctl','list-units','--all','--no-legend','--plain','sikkerheit-report-delivery-c12r1-rollback*']),
 'observationTimer':out(['systemctl','show','sikkerheit-company-m365-observation-end.timer','--property=ActiveState,NextElapseUSecRealtime']),
 'freeBytes':{p:shutil.disk_usage(p).free for p in ['/srv','/opt',docker]}}))
'''

# Reads the policy from the built assembly, so the release records what the service will send.
POLICY=r'''
open System
open System.IO
open System.Reflection
let dir = fsi.CommandLineArgs[1]
let aspnet =
    let root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(typeof<obj>.Assembly.Location), "..", "..", "Microsoft.AspNetCore.App"))
    Directory.GetDirectories(root) |> Array.filter (fun d -> Path.GetFileName(d).StartsWith("10.")) |> Array.maxBy (fun d -> Version(Path.GetFileName d))
AppDomain.CurrentDomain.add_AssemblyResolve(ResolveEventHandler(fun _ args ->
    [ dir; aspnet ] |> List.map (fun d -> Path.Combine(d, AssemblyName(args.Name).Name + ".dll")) |> List.tryFind File.Exists
    |> Option.map Assembly.LoadFrom |> Option.toObj))
let host = Assembly.LoadFrom(Path.Combine(dir, "Sikkerheit.Host.dll"))
let field (t: string) (f: string) = host.GetType(t, true).GetField(f, BindingFlags.Public ||| BindingFlags.Static).GetValue(null) :?> string
printfn "%s" (Text.Json.JsonSerializer.Serialize(dict [
    "portalPolicy", field "Sikkerheit.Host.Platform.SecurityHeadersMiddleware" "PortalPolicy"
    "printPolicy", field "Sikkerheit.Host.Reports.ReportEndpoints" "PrintContentSecurityPolicy" ]))
'''


def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


def save(name,value):
    p=WORK/(name+'.json')
    with p.open('x') as f:json.dump(value,f,indent=2)


def run(args,phase,cwd=ROOT,timeout=300,input=None):
    r=subprocess.run(args,cwd=cwd,capture_output=True,timeout=timeout,input=input)
    (WORK/(phase+'.stdout.private')).write_bytes(r.stdout);(WORK/(phase+'.stderr.private')).write_bytes(r.stderr)
    if r.returncode:raise RuntimeError('Phase failed: '+phase+'; inspect private evidence')
    return r.stdout


def assemblies(image,phase):
    out=run(['docker','run','--rm','--network=none','--platform=linux/amd64','--entrypoint','sha256sum',image,'/app/Sikkerheit.Host.dll','/app/Sikkerheit.Contracts.dll'],phase)
    return {path:digest for digest,path in (line.split() for line in out.decode().splitlines())}


def preflight():
    spec=importlib.util.spec_from_file_location('v2_preflight',ROOT/'tools/pilot/macos_vps_preflight.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    stamp=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
    value=json.loads(run([*SSH,'python3 -'],'preflight-'+stamp,timeout=150,input=module.REMOTE.encode()));save('preflight-'+stamp,value)
    targets=json.loads(run([*SSH,'python3 -'],'preflight-targets-'+stamp,timeout=60,input=TARGETS.encode()));save('preflight-targets-'+stamp,targets)
    # Candidate10 is live on schema 0010; candidate12 adds no migration.
    assert value['app']['imageId']==BASE_ID and len(value['database']['migrations'])==10 and value['database']['migrations'][-1]==MIGRATION
    assert value['app']['environment']['Jobs__Enabled']=='true' and value['app']['environment']['Jobs__SchedulerEnabled']=='true'
    assert all(targets['absent'].values()) and targets['operatorImage']==[BASE_ID] and targets['operatorCompanyScope'] and not targets['rollbackUnits']
    assert targets['operatorStopAt']=='2026-11-05T08:30:00+00:00'
    assert min(targets['freeBytes'].values())>4*1024**3
    print(json.dumps({'readOnly':True,'image':BASE_ID,'migrations':10,'organizations':len(value['database']['organizations']),
        'backupState':value['backup'].get('state'),'ready':value['readyByHost'],'operatorImage':targets['operatorImage'],
        'freeGiB':{k:round(v/1024**3,1) for k,v in targets['freeBytes'].items()}}))


def source():
    previous=json.loads((PREVIOUS/'identity.json').read_text())
    archive=PREVIOUS/'source-candidate.tar.gz'
    assert previous['imageId']==BASE_ID and sha(archive)==previous['artifacts'][archive.name]
    payload={}
    with tarfile.open(archive) as old:
        for member in old.getmembers():
            if member.isfile():payload[member.name]=(old.extractfile(member).read(),member.mode)
    old_manifest=json.loads(payload.pop('source-manifest.json')[0])
    for row in old_manifest['files']:assert hashlib.sha256(payload[row['path']][0]).hexdigest()==row['sha256']
    proof=json.loads((MAIN/'.dev/report-delivery-20261027/verification.json').read_text())
    assert proof['status']=='passed' and proof['tests']['total']==296
    tested={row['path']:row['sha256'] for row in proof['sourceFiles']}
    for name in OVERLAY:
        path=MAIN/name
        assert path.is_file() and not path.is_symlink()
        data=path.read_bytes()
        if name in tested:assert hashlib.sha256(data).hexdigest()==tested[name],name
        payload[name]=(data,0o644)
    # The published contract must not pull unrelated schema changes into the isolated release.
    old_api=json.loads(subprocess.run(['git','show','claude/print-fix-candidate11:development-package/specs/openapi.json'],
        cwd=MAIN,capture_output=True,check=True).stdout)
    new_api=json.loads(payload['development-package/specs/openapi.json'][0])
    assert old_api['components']==new_api['components']
    print_path='/api/v1/organizations/{organizationId}/reports/{reportId}/print'
    assert new_api['paths'].keys()-old_api['paths'].keys()=={print_path}
    assert {p for p in old_api['paths'] if old_api['paths'][p]!=new_api['paths'].get(p)}=={print_path.replace('/print','/download')}
    document={'kind':'selected-report-overlay','gitBase':'324c751','isCommittedRelease':False,'containsSecrets':False,
        'previousArchiveSha256':sha(archive),'overlay':list(OVERLAY),
        'files':[{'path':n,'bytes':len(v[0]),'sha256':hashlib.sha256(v[0]).hexdigest()} for n,v in sorted(payload.items())]}
    metadata=(json.dumps(document,sort_keys=True,indent=2)+'\n').encode()
    with (WORK/'source-candidate.tar.gz').open('xb') as raw,gzip.GzipFile(fileobj=raw,mode='wb',filename='',mtime=0) as zipped:
        with tarfile.open(fileobj=zipped,mode='w') as out:
            for name,(data,mode) in [*sorted(payload.items()),('source-manifest.json',(metadata,0o644))]:
                info=tarfile.TarInfo(name);info.size=len(data);info.mode=mode;info.mtime=0;out.addfile(info,io.BytesIO(data))
    value={'files':len(payload),'sourceManifestSha256':hashlib.sha256(metadata).hexdigest(),
        'sourceArchiveSha256':sha(WORK/'source-candidate.tar.gz'),'selectedOverlay':list(OVERLAY)}
    save('source',value);print(json.dumps({'frozenFiles':len(payload),'selectedSourceFiles':len(OVERLAY)}))


def freeze():
    previous=json.loads((PREVIOUS/'identity.json').read_text())
    assert previous['image']==BASE and previous['imageId']==BASE_ID
    archive=PREVIOUS/'source-candidate.tar.gz'
    if sha(archive)!=previous['artifacts']['source-candidate.tar.gz']:raise ValueError('Candidate10 source archive differs from its identity')
    trees={}
    for name,path in [('source',WORK/'source-candidate.tar.gz'),('previous-source',archive)]:
        tree=WORK/name;tree.mkdir()
        with tarfile.open(path) as a:a.extractall(tree,filter='data')
        manifest=json.loads((tree/'source-manifest.json').read_text())
        for item in manifest['files']:assert sha(tree/item['path'])==item['sha256']
        trees[name]={item['path']:item['sha256'] for item in manifest['files']}
    assert sha(WORK/'previous-source/source-manifest.json')==previous['sourceManifestSha256']
    new,old=trees['source'],trees['previous-source']
    changed={p for p in new.keys()&old.keys() if new[p]!=old[p]};added=new.keys()-old.keys();removed=old.keys()-new.keys()
    if (changed|added)-set(OVERLAY) or removed:raise ValueError('Unexpected source changes outside selected report overlay')
    assert not any(p.endswith(('packages.lock.json','package-lock.json','.csproj')) or '/Data/Migrations/' in p for p in changed|added)
    migrations=sorted(p for p in new if p.startswith('src/Sikkerheit.Host/Data/Migrations/') and p.endswith('.sql'))
    if len(migrations)!=10 or not migrations[-1].endswith('/'+MIGRATION):raise ValueError('Expected the ten migrations of candidate11')
    (WORK/'source/NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    save('freeze',{'sourceManifestSha256':sha(WORK/'source/source-manifest.json'),'previousSourceArchiveSha256':sha(archive),
        'changed':sorted(changed),'added':sorted(added),'removed':[],'newMigration':None})
    print('Frozen source verified; against candidate11 only '+', '.join(sorted(changed|added))+' differ.')


def build():
    source=WORK/'source';dotnet='/Users/oleksandr/.dotnet/dotnet';project=source/'src/Sikkerheit.Host/Sikkerheit.Host.csproj'
    portal=source/'src/Portal';(portal/'node_modules').symlink_to(MAIN/'src/Portal/node_modules',target_is_directory=True)
    run(['/Users/oleksandr/.local/opt/node24/bin/node',str(MAIN/'src/Portal/node_modules/typescript/bin/tsc'),'--noEmit'],'portal-types',cwd=portal)
    run(['/Users/oleksandr/.local/opt/node24/bin/node',str(MAIN/'src/Portal/node_modules/vite/bin/vite.js'),'build'],'portal-build',cwd=portal)
    run([dotnet,'restore',str(project),'--locked-mode','--configfile',str(source/'NuGet.Config'),'--disable-build-servers','-m:1'],'offline-restore')
    run([dotnet,'publish',str(project),'--no-restore','-c','Release','-p:UseAppHost=false','--disable-build-servers','-m:1','-o',str(WORK/'publish'),'-v:q'],'publish')
    previous=json.loads((PREVIOUS/'identity.json').read_text())
    image=json.loads(run(['docker','image','inspect',BASE],'base-inspect'))[0]
    assert image['Id']==BASE_ID and image['Architecture']=='amd64'
    host,contracts='/app/Sikkerheit.Host.dll','/app/Sikkerheit.Contracts.dll'
    assert assemblies(BASE,'base-assemblies')=={host:previous['hostAssemblySha256'],contracts:previous['contractsAssemblySha256']}
    # No production dependency changed: compare every other managed assembly and runtime/deps manifest to the base.
    hashes=run(['docker','run','--rm','--network=none','--platform=linux/amd64','--entrypoint','find',BASE,
        '/app','-maxdepth','1','-type','f','-exec','sha256sum','{}','+'],'base-runtime-hashes')
    runtime={Path(path).name:d for d,path in (line.split() for line in hashes.decode().splitlines())}
    replaced={'Sikkerheit.Host.dll','Sikkerheit.Contracts.dll','Sikkerheit.Host.pdb','Sikkerheit.Contracts.pdb'}
    for name,digest in runtime.items():
        if (name.endswith('.dll') or name.endswith(('.deps.json','.runtimeconfig.json'))) and name not in replaced:
            assert sha(WORK/'publish'/name)==digest,name
    context=WORK/'image';context.mkdir();payload=context/'payload';payload.mkdir();payload.chmod(0o755)
    for name in replaced:
        shutil.copyfile(WORK/'publish'/name,payload/name);(payload/name).chmod(0o444)
    shutil.copytree(WORK/'publish/wwwroot',payload/'wwwroot')
    # This controller uses umask077 for private evidence; public assets in the image need normal traversal/read modes.
    for path in [payload/'wwwroot', *(payload/'wwwroot').rglob('*')]:
        path.chmod(0o755 if path.is_dir() else 0o644)
    user=image['Config']['User'];assert user=='1654:1654'
    (context/'Dockerfile').write_text('FROM '+BASE+'\nUSER root\nCOPY --chown=0:0 payload/ /c12-patch/\n'
        'RUN rm -rf /app/wwwroot && cp -a /c12-patch/. /app/ && rm -rf /c12-patch\nUSER '+user+'\n')
    run(['docker','build','--network=none','--pull=false','--platform=linux/amd64','-t',TAG,str(context)],'image-build',timeout=300)
    new=json.loads(run(['docker','image','inspect',TAG],'image-inspect'))[0]
    # Runtime config stays exact; only the four files and static portal were replaced in the added image layers.
    assert new['Config']==image['Config'] and new['Architecture']=='amd64'
    assert new['RootFS']['Layers'][:len(image['RootFS']['Layers'])]==image['RootFS']['Layers']
    assert assemblies(TAG,'image-assemblies')=={host:sha(payload/'Sikkerheit.Host.dll'),contracts:sha(payload/'Sikkerheit.Contracts.dll')}
    image_files=run(['docker','run','--rm','--network=none','--platform=linux/amd64','--entrypoint','find',TAG,
        '/app/wwwroot','-type','f','-exec','sha256sum','{}','+'],'runtime-readable-portal')
    readable={p.removeprefix('/app/wwwroot/'):h for h,p in (line.split() for line in image_files.decode().splitlines())}
    assert readable=={p.relative_to(payload/'wwwroot').as_posix():sha(p) for p in (payload/'wwwroot').rglob('*') if p.is_file()}
    (WORK/'policy.fsx').write_text(POLICY)
    policy=json.loads(run([dotnet,'fsi','--exec',str(WORK/'policy.fsx'),str(WORK/'publish')],'portal-policy'))
    directives=[d.strip() for d in policy['portalPolicy'].split(';')]
    assert "style-src 'self'" in directives and "script-src 'self'" in directives
    assert 'unsafe-inline' not in policy['portalPolicy']
    assert policy['printPolicy'].startswith("sandbox allow-same-origin allow-modals; default-src 'none';")
    assets={p.relative_to(payload/'wwwroot').as_posix():sha(p) for p in (payload/'wwwroot').rglob('*') if p.is_file()}
    save('image',{'image':TAG,'imageId':new['Id'],'previousImageId':BASE_ID,'hostAssemblySha256':sha(payload/'Sikkerheit.Host.dll'),
        'contractsAssemblySha256':sha(payload/'Sikkerheit.Contracts.dll'),'replacedFiles':sorted(replaced), 'portalFiles':assets,
        'sourceManifestSha256':sha(source/'source-manifest.json'),'migration':MIGRATION,
        'migrationSha256':sha(source/'src/Sikkerheit.Host/Data/Migrations'/MIGRATION),**policy})
    print(json.dumps({'built':True,'image':new['Id'],'architecture':new['Architecture'],'portalFiles':len(assets)}))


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
    run(['scp','-q',str(WORK/'deployment.tar'),str(ROOT/'tools/pilot/report_delivery_release_remote.py'),'vardahei-vps:'+TARGET+'/'],'upload'+ATTEMPT,timeout=300)
    digest=run([*SSH,'sha256sum '+TARGET+'/deployment.tar'],'upload-check'+ATTEMPT).decode().split()[0]
    if digest!=json.loads((WORK/'bundle.json').read_text())['sha256']:raise RuntimeError('Uploaded bundle differs')
    print('Frozen artifacts uploaded and verified; running services unchanged.')


def remote(mode):
    value=json.loads(run([*SSH,'python3 -I '+TARGET+'/report_delivery_release_remote.py '+mode],mode+ATTEMPT,timeout=600))
    save(mode+ATTEMPT,value);print(json.dumps(value))


if __name__=='__main__':
    os.umask(0o077);WORK.mkdir(parents=True,exist_ok=True);mode=sys.argv[1]
    actions={'preflight':preflight,'source':source,'freeze':freeze,'build':build,'export':export,'upload':upload}
    if mode in actions:actions[mode]()
    elif mode in ['deploy','final','rollback']:remote(mode)
    else:raise ValueError('Unknown mode')
