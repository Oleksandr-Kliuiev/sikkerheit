"""Run the authorized company Graph GET diagnostic with two existing read-only secret mounts; remove scratch state."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

from company_deployment import ROOT, SSH, private

WORK = ROOT / '.dev/company-entra-focused-20261022'
CODE = r'''
import hashlib,json,os,pathlib,subprocess,sys,tempfile
os.umask(0o077)
image='sha256:89cbd67f0849b981fd560d4ec3193750bf459b9e58477740031e1dbb84c960a3'
name='sikkerheit-entra-focused-20261022'
def run(args,timeout=30):
    return subprocess.run(args,capture_output=True,check=True,timeout=timeout).stdout
def baseline():
    ids=run(['docker','ps','--all','--quiet']).decode().split()
    rows=json.loads(run(['docker','inspect',*ids]))
    return {x['Name']:{'id':x['Id'],'startedAt':x['State']['StartedAt'],'status':x['State']['Status']} for x in rows}
before=baseline()
app=json.loads(run(['docker','inspect','sikkerheit-test-app-1']))[0]
env=dict(x.split('=',1) for x in app['Config']['Env'] if '=' in x)
if app['Image']!=image or env.get('Jobs__Enabled')!='false' or env.get('Jobs__SchedulerEnabled')!='false':raise ValueError('runtime_changed')
root=pathlib.Path('/srv/sikkerheit-test')
config=json.loads((root/'config/appsettings.vps.json').read_text())
if config['M365']['CompanyTenantId']!='0d1a85ad-8071-4d43-bd29-602cebf92fe4' or config['M365']['ClientId']!='ac9d372d-12db-45bc-af5b-c843e578c87d':raise ValueError('tenant_client_mismatch')
def source(config_key):
    target=pathlib.PurePosixPath(config['M365'][config_key])
    for m in app['Mounts']:
        destination=pathlib.PurePosixPath(m['Destination'])
        if target.is_relative_to(destination):
            p=pathlib.Path(m['Source'])/target.relative_to(destination)
            if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root):raise ValueError('secret_path_refused')
            return str(p)
    raise ValueError('mount_not_found')
certificate=source('CertificateFile');password=source('CertificatePasswordFile')
contents=bytes.fromhex(PAYLOAD)
if hashlib.sha256(contents).hexdigest()!=DIGEST:raise ValueError('diagnostic_hash')
if run(['docker','ps','--all','--filter','name=^/'+name+'$','--quiet']).strip():raise ValueError('own_diagnostic_already_exists')
output=None
with tempfile.TemporaryDirectory(prefix='sikkerheit-entra-focused-',dir='/tmp') as temp:
    p=pathlib.Path(temp)/'Focused.dll';p.write_bytes(contents);p.chmod(0o444)
    args=['docker','run','--rm','--pull=never','--name',name,'--network','sikkerheit-test_outbound',
      '--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--user=1654:1654',
      '--memory=512m','--cpus=0.5','--ulimit','core=0:0','--log-driver=none',
      '--tmpfs','/tmp:rw,noexec,nosuid,size=32m,mode=1777','--env','DOTNET_EnableDiagnostics=0',
      '--mount','type=bind,src='+str(p)+',dst=/app/Focused.dll,readonly',
      '--mount','type=bind,src='+certificate+',dst=/run/focused/graph.pfx,readonly',
      '--mount','type=bind,src='+password+',dst=/run/focused/graph.password,readonly',
      '--entrypoint','dotnet',image,'exec','--depsfile','/app/Sikkerheit.Host.deps.json',
      '--runtimeconfig','/app/Sikkerheit.Host.runtimeconfig.json','/app/Focused.dll']
    try:
        result=subprocess.run(args,capture_output=True,timeout=510)
        if result.returncode:
            # The diagnostic emits only a closed failure code/type, never token/response bodies.
            sys.stderr.buffer.write(result.stderr[-2048:]);raise ValueError('focused_read_failed')
        if len(result.stdout)>2_000_000:raise ValueError('output_bound')
        output=json.loads(result.stdout)
    finally:
        existing=run(['docker','ps','--all','--filter','name=^/'+name+'$','--quiet']).decode().split()
        if existing:run(['docker','rm','--force',*existing])
after=baseline()
output['runtimePreservation']={'allPriorContainersUnchanged':before==after,'count':len(after),'scratchContainerRemoved':True,'temporaryDiagnosticFilesRemoved':True,'jobsEnabled':False,'schedulerEnabled':False}
if before!=after:raise ValueError('other_runtime_changed')
print(json.dumps(output))
'''


def main():
    os.umask(0o077)
    evidence = WORK if not (WORK / 'live.private.json').exists() else WORK / 'role-exclusion-resolution'
    if evidence != WORK:
        evidence.mkdir(mode=0o700)
    dll = (WORK / 'Focused.dll').read_bytes()
    code = CODE.replace('PAYLOAD', repr(dll.hex())).replace('DIGEST', repr(hashlib.sha256(dll).hexdigest()))
    result = subprocess.run([*SSH, 'python3 -'], input=code.encode(), capture_output=True, timeout=540)
    private(evidence / 'live.stderr.private', result.stderr)
    if result.returncode:
        raise ValueError('focused_read_stopped_inspect_private_evidence')
    data = json.loads(result.stdout)
    private(evidence / 'live.private.json', json.dumps(data, indent=2).encode())
    print(json.dumps({'capturedAt': data['capturedAt'], 'requests': data['requestCount'],
                      'usersRead': len(data['users']), 'policiesRead': len(data['policies']),
                      'graphMutationRequests': data['graphMutationRequests'],
                      'runtimePreservation': data['runtimePreservation']}))


if __name__ == '__main__':
    main()
