"""Read only the live VPS deployment before planning an installed macOS agent qualification."""
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/macos-vps-20261023'

REMOTE = r'''
import hashlib,http.client,json,pathlib,subprocess,datetime
def run(args):return subprocess.run(args,capture_output=True,check=True,timeout=45).stdout
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
containers=json.loads(run(['docker','inspect',*run(['docker','ps','-aq']).decode().split()]))
app=next(c for c in containers if c['Name']=='/sikkerheit-test-app-1')
env=dict(v.split('=',1) for v in app['Config']['Env'] if '=' in v)
root=pathlib.Path('/srv/sikkerheit-test')
config=json.loads((root/'config/appsettings.vps.json').read_text())
sql="""begin read only;set local statement_timeout='5s';select json_build_object(
 'migrations',(select json_agg(name order by name) from schema_migrations),
 'organizations',(select json_agg(json_build_object('id',id,'name',name,'status',status)) from organization),
 'devices',(select count(*) from device),'agentObservations',(select count(*) from observation where source='agent'),
 'graphObservations',(select count(*) from observation where source='graph'),
 'policies',(select json_agg(json_build_object('organizationId',organization_id,'version',version,'configuration',configuration)) from policy_revision),
 'runs',(select count(*) from collection_run),'reports',(select count(*) from report));rollback;"""
db=json.loads(run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres','-d','sikkerheit','-v','ON_ERROR_STOP=1','-c',sql]))
paths=[pathlib.Path('/etc/atlas-edge/Caddyfile'),root/'config/appsettings.vps.json']
paths += [p for d in ['certificates','runtime-secrets','db-secrets','restore-credentials'] for p in (root/d).rglob('*') if p.is_file()]
status={}
for host in ['sikkerheit.vardahei.tech','agent.sikkerheit.vardahei.tech']:
 c=http.client.HTTPConnection('127.0.0.1',18080,timeout=10)
 c.request('GET','/ready',headers={'Host':host});r=c.getresponse();r.read();status[host]=r.status;c.close()
result={'readOnly':True,'capturedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),
 'app':{'imageId':app['Image'],'startedAt':app['State']['StartedAt'],'id':app['Id'],
 'compose':app['Config']['Labels'],'environment':{k:v for k,v in env.items() if k.startswith(('Jobs__','Hosting__','Database__Migrate','Assurance__','AteraTickets__'))}},
 'hosting':config.get('Hosting'),'jobs':config.get('Jobs'),'database':db,'readyByHost':status,
 'protectedHashes':{str(p):sha(p) for p in paths},
 'containers':[{'name':c['Name'],'id':c['Id'],'startedAt':c['State']['StartedAt'],'status':c['State']['Status']} for c in containers],
 'caddyfile':pathlib.Path('/etc/atlas-edge/Caddyfile').read_text(),
 'caddyRuntime':json.loads(run(['docker','exec','atlas-edge-caddy-1','wget','-qO-','http://127.0.0.1:2019/config/'])),
 'backup':json.loads((root/'backups/status.json').read_text())}
print(json.dumps(result))
'''


if __name__ == '__main__':
    os.umask(0o077); WORK.mkdir(mode=0o700, parents=True, exist_ok=True)
    result = subprocess.run(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','vardahei-vps','python3 -'],
                            input=REMOTE.encode(),capture_output=True,timeout=150)
    (WORK/'preflight.stdout.private').write_bytes(result.stdout)
    (WORK/'preflight.stderr.private').write_bytes(result.stderr)
    if result.returncode: raise SystemExit('Read-only preflight failed; inspect private evidence')
    value=json.loads(result.stdout);(WORK/'preflight.json').write_text(json.dumps(value,indent=2)+'\n')
    print(json.dumps({'readOnly':True,'imageId':value['app']['imageId'],'hosting':value['hosting'],
        'runtime':value['app']['environment'],'migrations':value['database']['migrations'],
        'organizationCount':len(value['database']['organizations'] or []),'devices':value['database']['devices'],
        'agentObservations':value['database']['agentObservations'],'readyByHost':value['readyByHost'],
        'backupState':value['backup'].get('state')}))
