"""Run an aggregate-only candidate M365 probe in a disposable internal Docker network on the test VPS.

The live database is read only through pg_dump. The isolated Postgres uses tmpfs, has no published
ports, and the candidate process can connect only to that Postgres. No user data leaves the VPS.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/patch-qualification-candidate-20261028'
identity = json.loads((WORK / 'identity.json').read_text())
old = json.loads((ROOT / '.dev/atera-link-deploy-20261028/identity.json').read_text())
paths = {
    'probe.dll': ROOT / '.dev/patch-m365-probe-build/bin/Debug/net10.0/probe.dll',
    'Sikkerheit.Host.dll': WORK / 'publish/Sikkerheit.Host.dll',
    'Sikkerheit.Contracts.dll': WORK / 'publish/Sikkerheit.Contracts.dll',
    'migration.sql': WORK / 'source/src/Sikkerheit.Host/Data/Migrations/0014_patch_qualification.sql',
}
payload = {'previous': old['imageId'], 'host': identity['hostAssemblySha256'],
           'contracts': identity['contractsAssemblySha256'], 'migration': identity['migrationSha256'],
           'files': {name: base64.b64encode(path.read_bytes()).decode() for name, path in paths.items()},
           'smoke': '--smoke' in sys.argv[1:], 'fullJob': '--full' in sys.argv[1:], 'detail': '--detail' in sys.argv[1:]}
if any(arg not in ('--smoke', '--full', '--detail') for arg in sys.argv[1:]) or len(set(sys.argv[1:])) != len(sys.argv[1:]):
    raise ValueError('Expected optional --smoke, --full and --detail')
baseline = sorted((WORK / 'source/src/Sikkerheit.Host/Data/Migrations').glob('*.sql'))
if len(baseline) != 14: raise ValueError('Unexpected candidate migration count')
payload['migrations'] = {p.name: {'sha': hashlib.sha256(p.read_bytes()).hexdigest(),
                                 'sql': p.read_text()} for p in baseline}
for name, key in [('Sikkerheit.Host.dll', 'host'), ('Sikkerheit.Contracts.dll', 'contracts'), ('migration.sql', 'migration')]:
    if hashlib.sha256(paths[name].read_bytes()).hexdigest() != payload[key]:
        raise ValueError('candidate artifact identity mismatch: ' + name)
remote = r'''
import base64,hashlib,json,os,secrets,shutil,subprocess,sys,tempfile,time,uuid
D=json.loads(sys.stdin.buffer.read())
uid=uuid.uuid4().hex[:16]; name='patch_rehearsal_'+uid; network='patch-probe-'+uid; db=network+'-db'; probe=network+'-app'
tmp=tempfile.mkdtemp(prefix='sikkerheit-patch-probe-'); os.chmod(tmp,0o755)
created_network=False; created_db=False; created_probe=False
def run(args,data=None,timeout=180,check=True):
 p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
 if check and p.returncode: raise RuntimeError('operation failed: '+args[0]+' '+(args[1] if len(args)>1 else ''))
 return p.stdout
def sql(database, text):
 return run(['docker','exec','-i',db,'psql','-X','-qAt','-U','postgres','-d',database,'-v','ON_ERROR_STOP=1'],text.encode())
def live_image(): return json.loads(run(['docker','inspect','sikkerheit-test-app-1']))[0]['Image']
try:
 assert live_image()==D['previous'], 'live image changed'
 for path,value in D['files'].items():
  assert path in ('probe.dll','Sikkerheit.Host.dll','Sikkerheit.Contracts.dll','migration.sql')
  raw=base64.b64decode(value,validate=True)
  key={'Sikkerheit.Host.dll':'host','Sikkerheit.Contracts.dll':'contracts','migration.sql':'migration'}.get(path)
  if key: assert hashlib.sha256(raw).hexdigest()==D[key]
  with open(os.path.join(tmp,path),'xb') as stream:stream.write(raw)
  os.chmod(os.path.join(tmp,path),0o444)
 original=json.loads(run(['docker','inspect','sikkerheit-test-db-1']))[0]
 pg=original['Image']; app=D['previous']
 created_network=True; run(['docker','network','create','--internal','--label','sikkerheit.patch-probe='+uid,network])
 net=json.loads(run(['docker','network','inspect',network]))[0]
 assert net['Internal'] and not net['Containers']
 created_db=True; run(['docker','run','-d','--name',db,'--label','sikkerheit.patch-probe='+uid,'--network',network,
      '--network-alias','patch-db','--tmpfs','/var/lib/postgresql/data:rw,size=512m',
      '-e','POSTGRES_HOST_AUTH_METHOD=trust','-e','POSTGRES_DB=postgres','--pull=never',pg])
 for _ in range(60):
  if subprocess.run(['docker','exec',db,'pg_isready','-U','postgres'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:break
  time.sleep(1)
 else:raise RuntimeError('isolated database not ready')
 inspection=json.loads(run(['docker','inspect',db]))[0]
 assert not inspection['HostConfig']['PortBindings'] and set(inspection['NetworkSettings']['Networks'])=={network}
 sql('postgres',"create role sikkerheit_app login nobypassrls; create database "+name+";")
 dump=b''
 if D['smoke']:
  sql(name,'create table schema_migrations(name text primary key, sha256 text not null);')
  for file,entry in sorted(D['migrations'].items()):
   sql(name,entry['sql'].replace('{{app_role}}','sikkerheit_app'))
 else:
  current=json.loads(run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres','-d','sikkerheit',
    '-c',"begin read only;select json_object_agg(name,sha256) from schema_migrations;rollback;"]))
  assert current=={k:v['sha'] for k,v in D['migrations'].items() if not k.startswith('0014_')}, 'live schema changed'
  dump=run(['docker','exec','sikkerheit-test-db-1','pg_dump','-U','postgres','-d','sikkerheit','-Fc','--no-owner','--no-acl'])
  assert 0<len(dump)<300*1024*1024
  run(['docker','exec','-i',db,'pg_restore','-U','postgres','--exit-on-error','--no-owner','--no-acl','-d',name],dump)
  sql(name,open(os.path.join(tmp,'migration.sql')).read().replace('{{app_role}}','sikkerheit_app'))
 sql(name,"grant usage on schema public, app to sikkerheit_app; grant execute on all functions in schema app to sikkerheit_app; grant select,insert,update,delete on all tables in schema public to sikkerheit_app; revoke all on schema_migrations from sikkerheit_app; revoke update on finding_event, risk_decision, audit_event from sikkerheit_app;")
 assert json.loads(run(['docker','network','inspect',network]))[0]['Internal']
 mounts=[]
 for f in ('Sikkerheit.Host.dll','Sikkerheit.Contracts.dll'):
  mounts += ['--mount','type=bind,src='+os.path.join(tmp,f)+',dst=/app/'+f+',readonly']
 mounts += ['--mount','type=bind,src='+os.path.join(tmp,'probe.dll')+',dst=/app/probe.dll,readonly']
 created_probe=True; output=run(['docker','run','--name',probe,'--label','sikkerheit.patch-probe='+uid,'--network',network,
   '--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--user','1654:1654',
   '--tmpfs','/tmp:rw,noexec,nosuid,size=32m','--pull=never',*mounts,
   '-e','PATCH_PROBE_DATABASE=Host=patch-db;Database='+name+';Username=sikkerheit_app;Pooling=false',
   '-e','PATCH_PROBE_FULL_JOB='+str(D['fullJob']).lower(),
   '--entrypoint','dotnet',app,'exec','--depsfile','/app/Sikkerheit.Host.deps.json','--runtimeconfig',
   '/app/Sikkerheit.Host.runtimeconfig.json','/app/probe.dll'],timeout=240,check=False)
 # An unsuccessful process cannot be mistaken for a valid aggregate.
 state=json.loads(run(['docker','inspect',probe]))[0]['State']
 if state['ExitCode']!=0:raise RuntimeError('candidate probe failed with exit '+str(state['ExitCode']))
 aggregate=json.loads(output)
 assert set(aggregate)=={'activeOrganizations','subjectCount','completedJobs','fullJob','changedChecks','changedFields','assessments','findings','eventDelta'}
 assert aggregate['fullJob']==D['fullJob'] and (not D['fullJob'] or aggregate['completedJobs']==aggregate['activeOrganizations'])
 assert live_image()==D['previous']
 result={'isolated':True,'publishedPorts':False,'outboundNetwork':False,'liveImageUnchanged':True,
   'smoke':D['smoke'],'dumpSha256':hashlib.sha256(dump).hexdigest() if dump else None,'dumpBytes':len(dump),'aggregate':aggregate}
finally:
 if created_probe:run(['docker','rm','-f',probe],check=False)
 if created_db:run(['docker','rm','-f',db],check=False)
 if created_network:run(['docker','network','rm',network],check=False)
 shutil.rmtree(tmp)
 if subprocess.run(['docker','inspect',db],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:raise RuntimeError('database cleanup failed')
 if subprocess.run(['docker','inspect',probe],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:raise RuntimeError('probe cleanup failed')
 if subprocess.run(['docker','network','inspect',network],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:raise RuntimeError('network cleanup failed')
print(json.dumps(result))
'''
os.umask(0o077)
result = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps',
                         'python3 -c ' + shlex.quote(remote)], input=json.dumps(payload).encode(),
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
if result.returncode:
    raise RuntimeError('Isolated probe failed: ' + result.stderr.decode(errors='replace')[-1200:])
proof = json.loads(result.stdout)
suffix = ('-full' if payload['fullJob'] else '') + ('-detail' if payload['detail'] else '') + ('-smoke' if payload['smoke'] else '')
path = ROOT / ('.dev/patch-m365-isolated-probe' + suffix + '-20261028.json')
if path.exists(): raise RuntimeError('Evidence already exists; preserve it and choose a new path')
path.write_text(json.dumps(proof, indent=2) + '\n')
print(json.dumps(proof))
