"""Read-only report acceptance from the deployed Host DLL; returned HTML remains private and watermarked."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from deploy_portal_candidate04 import ROOT,WORK,PREPARED,TARGET,SSH,private


def build():
    identity=json.loads((PREPARED/'deployment-identity.json').read_text())
    libraries=PREPARED/'publish'
    import hashlib
    if hashlib.sha256((libraries/'Sikkerheit.Host.dll').read_bytes()).hexdigest()!=identity['hostAssemblySha256']:
        raise ValueError('verified_libraries_required')
    with tempfile.TemporaryDirectory(prefix='sikkerheit-readonly-report-') as folder:
        project=Path(folder)
        references=''.join('<Reference Include="'+name+'"><HintPath>'+str(libraries/(name+'.dll'))+'</HintPath></Reference>'
                           for name in ['Sikkerheit.Host','Sikkerheit.Contracts','Npgsql'])
        (project/'Probe.csproj').write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
            '<TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
            '</PropertyGroup><ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App" />'+references+
            '<Compile Include="'+str(ROOT/'tools/pilot/PortalReadonlyReportProbe.cs')+'" /></ItemGroup></Project>')
        (project/'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
        result=subprocess.run(['/Users/oleksandr/.dotnet/dotnet','build',str(project/'Probe.csproj'),'--disable-build-servers','-m:1',
            '--configfile',str(project/'NuGet.Config'),'-o',str(project/'out'),'-v:q'],capture_output=True,timeout=120)
        private(WORK/'report-probe-build.stdout.private',result.stdout);private(WORK/'report-probe-build.stderr.private',result.stderr)
        if result.returncode: raise ValueError('readonly_probe_build_failed')
        private(WORK/'PortalReadonlyReportProbe.dll',(project/'out/Probe.dll').read_bytes())


def execute():
    remote_path=TARGET+'/PortalReadonlyReportProbe.dll'
    with (WORK/'PortalReadonlyReportProbe.dll').open('rb') as stream:
        result=subprocess.run([*SSH,'umask 077; set -C; cat > '+shlex.quote(remote_path)+' && chmod 0444 '+shlex.quote(remote_path)],
                              stdin=stream,capture_output=True,timeout=60)
    if result.returncode: raise ValueError('probe_upload_failed')
    code=r'''
import json,os,pathlib,subprocess
os.umask(0o077)
artifact=pathlib.Path(TARGET)
identity=json.loads((artifact/'identity.json').read_text())
app=json.loads(subprocess.run(['docker','inspect','sikkerheit-test-app-1'],capture_output=True,check=True).stdout)[0]
if app['Image']!=identity['imageId']:raise ValueError('wrong_deployed_image')
labels=app['Config']['Labels']
command=['docker','compose','--env-file',labels['com.docker.compose.project.environment_file'],'--project-name','sikkerheit-test']
for path in labels['com.docker.compose.project.config_files'].split(','):command+=['--file',path]
command+=['--file',str(artifact/'compose.validation.yml'),'run','--rm','--no-deps','--pull','never',
    '--volume',str(artifact/'PortalReadonlyReportProbe.dll')+':/app/PortalReadonlyReportProbe.dll:ro',
    '--entrypoint','dotnet','app','exec','--depsfile','/app/Sikkerheit.Host.deps.json',
    '--runtimeconfig','/app/Sikkerheit.Host.runtimeconfig.json','/app/PortalReadonlyReportProbe.dll']
try:
 result=subprocess.run(command,capture_output=True,timeout=150)
 if result.returncode:
  (artifact/'report-probe-error.private').write_bytes(result.stdout+result.stderr)
  raise ValueError('readonly_report_probe_failed')
 print(result.stdout.decode(),end='')
finally:
 (artifact/'PortalReadonlyReportProbe.dll').unlink()
'''.replace('TARGET',repr(TARGET))
    result=subprocess.run([*SSH,'python3 -c '+shlex.quote(code)],capture_output=True,timeout=180)
    private(WORK/'deployed-report.stdout.private',result.stdout);private(WORK/'deployed-report.stderr.private',result.stderr)
    if result.returncode: raise ValueError('deployed_readonly_report_failed')
    value=json.loads(result.stdout)
    for language,html in value.pop('htmlByLanguage').items():private(WORK/('deployed-report-preview-'+language+'.html'),html.encode())
    private(WORK/'deployed-report-result.json',json.dumps(value,indent=2).encode())
    print(json.dumps(value))


if __name__=='__main__':
    os.umask(0o077);build();execute()
