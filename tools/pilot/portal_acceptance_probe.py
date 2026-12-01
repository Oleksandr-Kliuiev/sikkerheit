"""Build/run a diagnostic against the exact deployed Host DLL, inside the isolated acceptance lab."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from portal_acceptance_lab import ROOT, WORK, LAB, context


def build(label='', libraries=None, expected_host_sha='9b571e60a6446975467ae38da580e37c75c52335f14a6637c8832e14c85c3c5e'):
    libraries = libraries or ROOT / '.dev/company-full-restore-20261022/fixed-publish'
    if hashlib.sha256((libraries / 'Sikkerheit.Host.dll').read_bytes()).hexdigest() != expected_host_sha:
        raise ValueError('qualified_assembly_required')
    project = Path(tempfile.mkdtemp(prefix='sikkerheit-portal-acceptance-'))
    references = ''.join('<Reference Include="' + n + '"><HintPath>' + str(libraries / (n + '.dll'))
                         + '</HintPath></Reference>' for n in ['Sikkerheit.Host','Sikkerheit.Contracts','Npgsql'])
    (project / 'Probe.csproj').write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
        '<TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
        '</PropertyGroup><ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App" />' + references
        + '<Compile Include="' + str(ROOT / 'tools/pilot/PortalAcceptanceProbe.cs') + '" /></ItemGroup></Project>')
    (project / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    m, _, _, _ = context()
    m.command(['/Users/oleksandr/.dotnet/dotnet','build',str(project / 'Probe.csproj'),'--configfile',
               str(project / 'NuGet.Config'),'-o',str(project / 'out'),'-v:q'], 'build-acceptance-probe' + label)
    target = WORK / 'PortalAcceptanceProbe.dll'
    partial = target.with_suffix('.partial')
    shutil.copyfile(project / 'out/Probe.dll', partial); partial.chmod(0o444); partial.replace(target)
    print('Exact-image diagnostic compiled without new dependencies.')


def attach():
    _, r, _, _ = context()
    config = json.loads(r.COMPOSE.read_text())
    probe = json.loads(json.dumps(config['services']['probe']))
    probe['entrypoint'][-1] = '/app/PortalAcceptanceProbe.dll'
    probe['volumes'] = [v for v in probe['volumes'] if v['target'] != '/app/RestoreLabProbe.dll']
    probe['volumes'].append(r.bind(WORK / 'PortalAcceptanceProbe.dll', '/app/PortalAcceptanceProbe.dll'))
    config['services']['portal-probe'] = probe
    r.COMPOSE.write_text(json.dumps(config, indent=2))


def run(mode, args, label=''):
    m, r, _, _ = context()
    result = r.compose('run','--rm','--no-deps','portal-probe',mode,*args,
                       phase='acceptance-probe-' + mode + ('-' + args[0] if args else '') + label, timeout=180)
    value = json.loads(result.stdout)
    if mode == 'sessions':
        m.save('lab-sessions', value)
        print('Four synthetic sessions created only in the local lab.')
    elif mode == 'preview':
        m.save('report-preview', value)
        for language in ['nb','nn','en']:
            content = r.compose('exec','-T','app','cat','/var/lib/sikkerheit/files/reports/acceptance-preview/' + language + '.html',
                                phase='copy-preview-' + language + label).stdout
            with (WORK / ('preview-' + language + '.private.html')).open('xb') as out: out.write(content)
        print('Simulated current-week report rendered in nb, nn and en; not a completed production report.')
    else:
        m.save('generated-report-' + args[0], value)
        print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    mode = sys.argv[1]
    if mode == 'build': build(sys.argv[2] if len(sys.argv)>2 else '')
    elif mode == 'attach': attach()
    elif mode == 'sessions': run(mode, [], sys.argv[2] if len(sys.argv)>2 else '')
    else: run(mode, sys.argv[2:])
