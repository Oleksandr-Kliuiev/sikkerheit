"""Compile an exact-DLL GET-only portal role inventory, retaining identifiers only in private evidence."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from company_deployment import ROOT,SSH,private
from run_entra_focused_read import CODE

WORK=ROOT/'.dev/company-pilot-four-stage-20261022'
LIBRARIES=ROOT/'.dev/company-portal-presentation-20261022/publish'


def main():
    os.umask(0o077)
    if hashlib.sha256((LIBRARIES/'Sikkerheit.Host.dll').read_bytes()).hexdigest()!='ebf1dda5f766ebac47638128a1c6b58386cd0652426039901cbd32ea5cd3e152':
        raise ValueError('wrong_host_libraries')
    with tempfile.TemporaryDirectory(prefix='sikkerheit-role-inventory-') as temp:
        project=Path(temp)
        references=''.join('<Reference Include="'+n+'"><HintPath>'+str(LIBRARIES/(n+'.dll'))+'</HintPath></Reference>' for n in ['Sikkerheit.Host','Sikkerheit.Contracts'])
        (project/'Probe.csproj').write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup><ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App" />'+references+'<Compile Include="'+str(ROOT/'tools/pilot/PortalRoleInventory.cs')+'" /></ItemGroup></Project>')
        (project/'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
        result=subprocess.run(['/Users/oleksandr/.dotnet/dotnet','build',str(project/'Probe.csproj'),'--disable-build-servers','-m:1','--configfile',str(project/'NuGet.Config'),'-o',str(project/'out'),'-v:q'],capture_output=True,timeout=120)
        private(WORK/'role-inventory-build.stdout.private',result.stdout);private(WORK/'role-inventory-build.stderr.private',result.stderr)
        if result.returncode:raise ValueError('inventory_build_failed')
        payload=(project/'out/Probe.dll').read_bytes()
    code=CODE.replace('sha256:89cbd67f0849b981fd560d4ec3193750bf459b9e58477740031e1dbb84c960a3','sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3')
    code=code.replace('sikkerheit-entra-focused-20261022','sikkerheit-portal-role-inventory-20261022')
    code=code.replace('PAYLOAD',repr(payload.hex())).replace('DIGEST',repr(hashlib.sha256(payload).hexdigest()))
    result=subprocess.run([*SSH,'python3 -'],input=code.encode(),capture_output=True,timeout=240)
    private(WORK/'role-inventory.stderr.private',result.stderr)
    if result.returncode:raise ValueError('inventory_read_failed_inspect_private_evidence')
    value=json.loads(result.stdout);private(WORK/'role-inventory.private.json',json.dumps(value,indent=2).encode())
    counts={role:sum(r['role']==role and r['user'].get('accountEnabled') is True for r in value['effective']) for role in ['Admin','Technician','Reader']}
    receipt={'activeUsersByPortalRole':counts,'requestCount':value['requestCount'],'accountsCreated':0,'assignmentsChanged':0,'graphMutationRequests':0,'preservation':value['runtimePreservation']}
    private(WORK/'role-inventory-result.json',json.dumps(receipt,indent=2).encode());print(json.dumps(receipt))


if __name__=='__main__':main()
