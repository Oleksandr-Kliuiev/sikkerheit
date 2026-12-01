"""One owner-approved, already queued company run; always restore the closed worker profile."""
from pathlib import Path
import os
import subprocess

from company_deployment import SSH

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/company-m365-first-connection-20261022/manual-run'
REMOTE = '/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate02/manual-run'
UNIT = 'sikkerheit-company-m365-once-20261022'

CODE = r'''
import fcntl,http.client,json,os,pathlib,subprocess,sys,time
from datetime import datetime,timezone
os.umask(0o077)
work=pathlib.Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate02/manual-run')
root=pathlib.Path('/srv/sikkerheit-test')
org='01a16311-1796-750c-907d-f878392c5bb2'
run_id='01a16320-152e-7985-bb6f-f207aeda9bd7'
image='sha256:89cbd67f0849b981fd560d4ec3193750bf459b9e58477740031e1dbb84c960a3'
previous='/srv/sikkerheit-test-artifacts/company-m365-20261021-candidate01'
release='/opt/sikkerheit/releases/company-m365-20261022-candidate02'
artifact='/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate02'
base=['docker','compose','--env-file',artifact+'/deployment.env','--project-name','sikkerheit-test',
 '--file',release+'/infra/vps/compose.yml','--file',release+'/infra/vps/compose.hostinger-test.yml',
 '--file',previous+'/proposals/compose.deployment.json']
def command(args,timeout=120):
    p=subprocess.run(args,capture_output=True,timeout=timeout)
    if p.returncode:
        (work/('error-'+str(time.time_ns())+'.private')).write_bytes(p.stdout+p.stderr)
        raise ValueError('command_failed_'+args[0])
    return p.stdout
def save(name,data):
    p=work/(name+'.json'); temporary=p.with_suffix('.partial')
    temporary.write_text(json.dumps(data,indent=2)); temporary.replace(p)
def metadata():
    sql="""BEGIN READ ONLY; SET LOCAL statement_timeout='10s';
SELECT json_build_object(
 'organizationCount',(SELECT count(*) FROM organization),
 'policy',(SELECT json_build_object('version',version,'activeCheckIds',configuration->'activeCheckIds') FROM policy_revision WHERE organization_id='ORG' ORDER BY version DESC LIMIT 1),
 'tenant',(SELECT json_build_object('status',status,'tenantId',entra_tenant_id,'lastCollectedAt',last_collected_at,'lastCollectionState',last_collection_state,'capabilities',capabilities) FROM tenant_connection WHERE organization_id='ORG'),
 'runs',(SELECT coalesce(json_agg(json_build_object('id',id,'trigger',trigger,'state',state,'queuedAt',queued_at,'startedAt',started_at,'completedAt',completed_at,'failureCode',failure_code,'capabilities',capabilities,'usersComplete',users_complete,'entraP1',entra_p1,'policyVersion',policy_version)),'[]') FROM collection_run),
 'jobs',(SELECT coalesce(json_agg(json_build_object('type',type,'state',state,'organizationId',organization_id)),'[]') FROM job)); ROLLBACK;""".replace('ORG',org)
    value=json.loads(command(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres','-d','sikkerheit','-c',sql]))
    app=json.loads(command(['docker','inspect','sikkerheit-test-app-1']))[0]
    env=dict(x.split('=',1) for x in app['Config']['Env'] if '=' in x)
    value['runtime']={'imageId':app['Image'],'jobsEnabled':env.get('Jobs__Enabled'),'schedulerEnabled':env.get('Jobs__SchedulerEnabled'),'running':app['State']['Running']}
    value['capturedAt']=datetime.now(timezone.utc).isoformat()
    return value
def containers():
    ids=command(['docker','ps','--all','--quiet']).decode().split()
    result={}
    for v in json.loads(command(['docker','inspect',*ids])):
        if v['Name']=='/sikkerheit-test-app-1': continue
        result[v['Name']]={'id':v['Id'],'startedAt':v['State']['StartedAt'],'status':v['State']['Status']}
    return result
def transition(stage):
    with (root/'.maintenance.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        compose=[*base,'--file',previous+'/launch-final/compose.company-m365.'+stage+'.json']
        command([*compose,'config','--quiet'])
        command([*compose,'up','--detach','--no-deps','--no-build','app'],240)
    for _ in range(60):
        c=http.client.HTTPConnection('127.0.0.1',18080,timeout=3)
        try:
            c.request('GET','/ready',headers={'Host':'sikkerheit.vardahei.tech'})
            r=c.getresponse();r.read()
            if r.status==200: return
        except (OSError,http.client.HTTPException): pass
        finally: c.close()
        time.sleep(1)
    raise ValueError('readiness_not_confirmed')
if '--close' in sys.argv:
    current=metadata()
    if current['runtime']['jobsEnabled']!='false': transition('closed')
    final=metadata(); save('closed-confirmation',final)
    if final['runtime']['jobsEnabled']!='false' or final['runtime']['schedulerEnabled']!='false': raise ValueError('not_closed')
    raise SystemExit(0)
baseline=containers();save('containers-before',baseline)
before=metadata();save('before',before)
if before['runtime']!={'imageId':image,'jobsEnabled':'false','schedulerEnabled':'false','running':True}: raise ValueError('runtime_changed')
if before['organizationCount']!=1 or before['policy']['version']!=2 or sorted(before['policy']['activeCheckIds'])!=['M365-001','M365-002','M365-003','M365-004','M365-005','M365-006','WIN-011']: raise ValueError('scope_changed')
if before['tenant']['status']!='active' or before['tenant']['tenantId']!='0d1a85ad-8071-4d43-bd29-602cebf92fe4': raise ValueError('tenant_changed')
if len(before['runs'])!=1 or before['runs'][0]['id']!=run_id or before['runs'][0]['state']!='queued' or before['runs'][0]['trigger']!='manual': raise ValueError('run_changed')
if sorted((j['type'],j['state'],j['organizationId']) for j in before['jobs'])!=[('m365_collect','queued',org),('recalculate_policy','queued',org)]: raise ValueError('queue_changed')
watch=json.loads(command(['/usr/bin/python3','-I','/opt/sikkerheit/tools/vps/pilot_watch.py','--root',str(root)],180));save('guard',watch)
if watch.get('healthy') is not True: raise ValueError('storage_guard_closed')
try:
    transition('manual')
    deadline=time.monotonic()+1200
    while True:
        current=metadata();save('progress',current)
        if len(current['runs'])!=1 or current['runs'][0]['id']!=run_id: raise ValueError('unexpected_run')
        if current['runs'][0]['state'] in ('completed','partial','failed'):
            if not any(j['state']=='running' for j in current['jobs']): break
        if time.monotonic()>deadline: raise ValueError('bounded_wait_expired')
        time.sleep(5)
    save('collection-result',current)
finally:
    transition('closed')
    final=metadata();save('closed-confirmation',final)
    after=containers();save('containers-after',after)
    save('preservation',{'otherContainersUnchanged':baseline==after,'count':len(after)})
    if baseline!=after: raise ValueError('other_container_changed')
    if final['runtime']!={'imageId':image,'jobsEnabled':'false','schedulerEnabled':'false','running':True}: raise ValueError('final_runtime_changed')
'''


def main():
    os.umask(0o077)
    WORK.mkdir(mode=0o700)
    (WORK / 'worker.py').write_text(CODE)
    bootstrap = "import pathlib,subprocess; p=pathlib.Path(" + repr(REMOTE) + "); p.mkdir(mode=0o700); (p/'worker.py').write_text(" + repr(CODE) + "); subprocess.run(" + repr([
        'systemd-run', '--no-block', '--unit', UNIT, '--property=Type=oneshot', '--property=UMask=0077',
        '--property=TimeoutStartSec=24min', '--property=TimeoutStopSec=5min',
        '--property=ExecStopPost=/usr/bin/python3 -I ' + REMOTE + '/worker.py --close',
        '/usr/bin/python3', '-I', REMOTE + '/worker.py']) + ",check=True)"
    result = subprocess.run([*SSH, 'python3 -'], input=bootstrap.encode(), capture_output=True, timeout=30)
    (WORK / 'launch.stdout.private').write_bytes(result.stdout)
    (WORK / 'launch.stderr.private').write_bytes(result.stderr)
    if result.returncode:
        raise ValueError('launch_stopped_inspect_private_evidence')
    print('Approved existing run dispatched; no new collection queued.')


if __name__ == '__main__':
    main()
