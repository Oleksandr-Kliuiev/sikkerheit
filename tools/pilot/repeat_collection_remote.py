"""Bounded second company collection; composed after restore_fix_remote's read-only helpers."""
import fcntl
import time
from datetime import datetime, timezone

ARTIFACT = Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/repeat-run')
IMAGE = 'sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3'
ORG = '01a16311-1796-750c-907d-f878392c5bb2'
FIRST = '01a16320-152e-7985-bb6f-f207aeda9bd7'


def data_state():
    # Never select login/session/cache material. PII stays in private evidence.
    sql = """
    begin isolation level repeatable read read only;
    set local statement_timeout='20s';
    select json_build_object(
      'policy',(select configuration from policy_revision order by version desc limit 1),
      'connection',(select to_jsonb(t)-'last_collected_at'-'last_collection_state'-'capabilities'-'entra_p1' from tenant_connection t),
      'runs',(select coalesce(json_agg(t order by queued_at),'[]') from collection_run t),
      'subjects',(select coalesce(json_agg(t order by id),'[]') from subject t),
      'observations',(select coalesce(json_agg(t order by id),'[]') from observation t),
      'assessments',(select coalesce(json_agg(t order by id),'[]') from assessment t),
      'jobs',(select coalesce(json_agg(json_build_object('id',id,'type',type,'inputId',input_id,
        'organizationId',organization_id,'state',state,'attempts',attempts,'createdAt',created_at,
        'completedAt',completed_at,'lastError',last_error) order by created_at),'[]') from job),
      'findings',(select count(*) from finding),
      'findingEvents',(select count(*) from finding_event),
      'reports',(select count(*) from report),
      'idempotency',(select coalesce(json_agg(json_build_object('operation',operation_id,'key',key,
        'resultId',result_id,'status',response_status,'createdAt',created_at) order by created_at),'[]')
        from idempotency_record where operation_id='requestCollection'));
    rollback;
    """
    return json.loads(run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt',
                          '-U','postgres','-d','sikkerheit','-v','ON_ERROR_STOP=1','-c',sql]))


def capture():
    return {'snapshot': snapshot(), 'data': data_state(), 'capturedAt': datetime.now(timezone.utc).isoformat()}


def check_closed(value):
    state, data = value['snapshot'], value['data']
    app = state['app']
    if app['imageId'] != IMAGE or app['jobsEnabled'] != 'false' or app['schedulerEnabled'] != 'false':
        raise ValueError('runtime_not_closed_candidate04')
    if app['migrateOnStart'] != 'false' or state['database']['organizations'] != 1:
        raise ValueError('scope_changed')
    if state['database']['policyVersion'] != 2 or state['database']['activeConnections'] != 1:
        raise ValueError('policy_or_connection_changed')
    ids = sorted(k for k in data['policy']['activeCheckIds'] if k.startswith('M365-'))
    if ids != ['M365-00'+str(i) for i in range(1,7)]: raise ValueError('check_scope_changed')
    if any(data['policy']['checks'][k]['assessmentMode'] != 'informational' for k in ids):
        raise ValueError('assessment_enabled')
    if any(a['assessment_mode'] != 'informational' or a['result'] is not None for a in data['assessments']):
        raise ValueError('unexpected_assessment')
    if data['connection']['entra_tenant_id'] != '0d1a85ad-8071-4d43-bd29-602cebf92fe4':
        raise ValueError('tenant_changed')
    if state['ready']['status'] != 200: raise ValueError('not_ready')


def save(name, value):
    path = ARTIFACT / (name+'.json')
    temporary = path.with_suffix('.partial')
    temporary.write_text(json.dumps(value, indent=2))
    temporary.replace(path)


def composition(state):
    files = state['app']['composeFiles'].split(',')
    if 'candidate04/infra/vps/compose.yml' not in files[0] or not files[-1].endswith('compose.company-m365.closed.json'):
        raise ValueError('unexpected_composition')
    base = ['docker','compose','--env-file',state['app']['envFile'],'--project-name','sikkerheit-test']
    for file in files: base += ['--file',file]
    return base


def transition(command):
    with (ROOT/'.maintenance.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        run([*command,'config','--quiet'])
        run([*command,'up','--detach','--no-deps','--no-build','--pull','never','app'],240)
    wait_ready()


def close():
    context = json.loads((ARTIFACT/'worker-context.json').read_text())
    app = json.loads(run(['docker','inspect',APP]))[0]
    env = dict(x.split('=',1) for x in app['Config']['Env'] if '=' in x)
    if app['Image'] != IMAGE: raise ValueError('unexpected_image_at_close')
    if env.get('Jobs__Enabled') != 'false' or env.get('Jobs__SchedulerEnabled') != 'false' or not app['State']['Running']:
        transition(context['closedCommand'])
    final = capture()
    save('closed-confirmation', final)
    check_closed(final)
    return {'jobsEnabled': final['snapshot']['app']['jobsEnabled'],
            'schedulerEnabled': final['snapshot']['app']['schedulerEnabled']}


def launch():
    if ARTIFACT.exists(): raise ValueError('already_dispatched_inspect_existing_unit')
    before = capture(); check_closed(before)
    runs = before['data']['runs']
    old = [r for r in runs if r['id'] == FIRST and r['state'] == 'completed']
    new = [r for r in runs if r['id'] != FIRST]
    if len(runs)!=2 or len(old)!=1 or len(new)!=1 or new[0]['state']!='queued' or new[0]['trigger']!='manual':
        raise ValueError('exact_second_queued_run_required')
    pending = [j for j in before['data']['jobs'] if j['state'] in ('queued','running')]
    if len(pending)!=1 or pending[0]['type']!='m365_collect' or pending[0]['state']!='queued' or pending[0]['inputId']!=new[0]['id'] or pending[0]['organizationId']!=ORG:
        raise ValueError('unexpected_pending_jobs')
    guard = json.loads(run(['/usr/bin/python3','-I','/opt/sikkerheit/tools/vps/pilot_watch.py','--root',str(ROOT)],180))
    if guard.get('healthy') is not True: raise ValueError('storage_guard_closed')
    ARTIFACT.mkdir(mode=0o700)
    save('before',before);save('guard',guard)
    closed = composition(before['snapshot'])
    overlay = ARTIFACT/'compose.once.json'
    overlay.write_text(json.dumps({'services':{'app':{'environment':{'Jobs__Enabled':'true','Jobs__SchedulerEnabled':'false'}}}}))
    manual = [*closed,'--file',str(overlay)]
    closed_config = json.loads(run([*closed,'--profile','maintenance','config','--format','json']))
    manual_config = json.loads(run([*manual,'--profile','maintenance','config','--format','json']))
    manual_config['services']['app']['environment']['Jobs__Enabled']='false'
    if manual_config != closed_config: raise ValueError('composition_change_wider_than_workers')
    save('worker-context',{'closedCommand':closed,'manualCommand':manual,'runId':new[0]['id']})
    (ARTIFACT/'worker.py').write_text(Path(__file__).read_text())
    unit = 'sikkerheit-company-m365-repeat-20261022'
    run(['systemd-run','--no-block','--unit',unit,'--property=Type=oneshot','--property=UMask=0077',
         '--property=TimeoutStartSec=24min','--property=TimeoutStopSec=5min',
         '--property=ExecStopPost=/usr/bin/python3 -I '+str(ARTIFACT/'worker.py')+' close',
         '/usr/bin/python3','-I',str(ARTIFACT/'worker.py'),'worker'])
    return {'dispatched':True,'unit':unit,'runId':new[0]['id'],'noCollectionQueuedByHelper':True}


def worker():
    context = json.loads((ARTIFACT/'worker-context.json').read_text())
    try:
        current = capture(); check_closed(current)
        if current['data'] != json.loads((ARTIFACT/'before.json').read_text())['data']:
            raise ValueError('data_changed_before_worker')
        transition(context['manualCommand'])
        deadline = time.monotonic()+1200
        while True:
            data = data_state();save('progress',data)
            target = [r for r in data['runs'] if r['id']==context['runId']]
            if len(data['runs'])!=2 or len(target)!=1: raise ValueError('unexpected_run')
            if target[0]['state'] in ('completed','partial','failed') and not any(j['state']=='running' for j in data['jobs']):
                save('collection-result',data);break
            if time.monotonic()>deadline: raise ValueError('bounded_wait_expired')
            time.sleep(5)
    finally:
        close()


os.umask(0o077)
mode = sys.argv[1]
if mode == 'capture': value=capture()
elif mode == 'launch': value=launch()
elif mode == 'worker': worker();value={'finished':True}
elif mode == 'close': value=close()
elif mode == 'backup':
    before=capture();check_closed(before)
    if any(j['state'] in ('queued','running') for j in before['data']['jobs']): raise ValueError('pending_jobs')
    run(['systemctl','start','sikkerheit-company-pilot-backup.service'],240)
    wait_ready();after=capture();check_closed(after)
    neighbors=preserve(before['snapshot'],after['snapshot'])
    if before['data']!=after['data']: raise ValueError('data_changed_during_backup')
    value={'state':after,'neighborsPreserved':neighbors,'dataUnchangedDuringBackup':True}
elif mode == 'status':
    value={'unit':run(['systemctl','show','sikkerheit-company-m365-repeat-20261022','--property=ActiveState,SubState,Result']).decode(),
           'state':capture(),'closedConfirmationExists':(ARTIFACT/'closed-confirmation.json').exists()}
else: raise ValueError('unknown_mode')
print(json.dumps(value))
