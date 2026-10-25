"""Offline, frozen-source qualification for the four owner-approved company pilot stages."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
WORK=ROOT/'.dev/company-pilot-four-stage-20261022'
SOURCE=WORK/'source'
DOTNET='/Users/oleksandr/.dotnet/dotnet'


def command(args,phase,timeout=300):
    if (WORK/(phase+'.stdout.private')).exists():phase+='-'+str(time.time_ns())
    result=subprocess.run(args,cwd=SOURCE,capture_output=True,timeout=timeout)
    for suffix,data in [('stdout',result.stdout),('stderr',result.stderr)]:
        with (WORK/(phase+'.'+suffix+'.private')).open('xb') as out:out.write(data)
    if result.returncode:raise ValueError('phase_failed_'+phase)
    print(json.dumps({'phase':phase,'passed':True}))


def prepare():
    import hashlib
    frozen=ROOT/'.dev/company-portal-presentation-20261022/source'
    shutil.copytree(frozen,SOURCE,ignore=shutil.ignore_patterns('bin','obj','node_modules','wwwroot'))
    # Frozen runtime sources match the deployed candidate04; test-only inputs come from this working copy.
    for name in ['Sikkerheit.UnitTests','Sikkerheit.IntegrationTests']:
        shutil.copytree(ROOT/'tests'/name,SOURCE/'tests'/name,ignore=shutil.ignore_patterns('bin','obj'))
    (SOURCE/'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    receipt={'deployedImage':'sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3',
             'externalPackageSources':False,'runtimeInputs':{}}
    for folder in ['src/Sikkerheit.Host','src/Sikkerheit.Contracts']:
        for file in (SOURCE/folder).rglob('*'):
            if file.is_file():receipt['runtimeInputs'][str(file.relative_to(SOURCE))]=hashlib.sha256(file.read_bytes()).hexdigest()
    (WORK/'qualification-source.json').write_text(json.dumps(receipt,indent=2))
    print('Exact candidate04 runtime sources copied; tests use synthetic tenants and local PostgreSQL.')


def tests(kind):
    name='Sikkerheit.'+('UnitTests' if kind=='unit' else 'IntegrationTests')
    project=SOURCE/'tests'/name/(name+'.csproj')
    command([DOTNET,'restore',str(project),'--locked-mode','--configfile',str(SOURCE/'NuGet.Config'),
             '--disable-build-servers','-m:1'],kind+'-offline-restore')
    classes=['GraphRetryTests','ReportPeriodTests','ReportHtmlTests','JobOptionsTests','ExecutionMetricsTests'] if kind=='unit' else [
        'PilotCollectionResilienceTests','M365CollectionTests','JobConcurrencyTests','ReportApiTests','StaffSignInTests','OrganizationApiTests']
    command([DOTNET,'build',str(project),'--no-restore','--disable-build-servers','-m:1','-v:q'],kind+'-build')
    assembly=project.parent/'bin/Debug/net10.0'/(name+'.dll')
    filters=[part for name in classes for part in ['-class','*.'+name]]
    (WORK/'test-results').mkdir(exist_ok=True)
    command([DOTNET,str(assembly),'-noColor','-parallelMode','none','-maxThreads','1',*filters,
             '-result-xml',str(WORK/'test-results'/(kind+'-'+str(time.time_ns())+'.xml'))],kind+'-tests',600)


if __name__=='__main__':
    os.umask(0o077)
    mode=sys.argv[1]
    if mode=='prepare':prepare()
    elif mode in ['unit','integration']:tests(mode)
    else:raise ValueError('unknown_mode')
