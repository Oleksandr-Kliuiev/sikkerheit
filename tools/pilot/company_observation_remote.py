"""Approved company-only observation. Prefixed by restore_fix_remote's helpers; no tenant/policy writes."""
import fcntl
import time
from datetime import datetime, timezone

ARTIFACT=Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation')
IMAGE='sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3'
ORG='01a16311-1796-750c-907d-f878392c5bb2'
DEADLINE=datetime.fromisoformat('2026-11-05T08:30:00+00:00')
UNIT='sikkerheit-company-m365-observation-end'


def metadata():
    sql="""
    begin isolation level repeatable read read only;set local statement_timeout='20s';
    select json_build_object(
      'organizationCount',(select count(*) from organization),
      'organization',(select json_build_object('id',id,'status',status) from organization),
      'policyVersion',(select max(version) from policy_revision),
      'policy',(select configuration from policy_revision order by version desc limit 1),
      'connection',(select json_build_object('status',status,'tenantId',entra_tenant_id,'lastCollectedAt',last_collected_at,'state',last_collection_state) from tenant_connection),
      'users',(select count(*) from subject where type='user' and retired_at is null),
      'runs',(select coalesce(json_agg(json_build_object('id',r.id,'state',r.state,'trigger',r.trigger,'queuedAt',r.queued_at,
        'startedAt',r.started_at,'completedAt',r.completed_at,'failureCode',r.failure_code,'usersComplete',r.users_complete,
        'entraP1',r.entra_p1,'capabilities',r.capabilities,'policyVersion',r.policy_version,
        'observations',(select count(*) from observation o where o.collection_run_id=r.id)) order by r.queued_at),'[]') from collection_run r),
      'jobs',(select coalesce(json_agg(json_build_object('id',id,'type',type,'organizationId',organization_id,'state',state,
        'periodKey',period_key,'attempts',attempts,'createdAt',created_at,'nextAttemptAt',next_attempt_at,'completedAt',completed_at) order by created_at),'[]') from job),
      'reports',(select coalesce(json_agg(json_build_object('id',id,'state',state,'periodStart',period_start,'periodEnd',period_end,
        'language',language,'createdAt',created_at,'m365AssessmentDisabled',snapshot->'m365AssessmentDisabled',
        'informationalCount',jsonb_array_length(snapshot->'informationalChecks')) order by created_at),'[]') from report),
      'm365AssessedRows',(select count(*) from assessment where check_id like 'M365-%' and (assessment_mode<>'informational' or result is not null)),
      'm365Observations',(select count(*) from observation where source='graph'),
      'm365DuplicateObservations',(select coalesce(sum(n-1),0) from (select count(*) n from observation where source='graph' group by organization_id,collection_run_id,subject_id,check_id having count(*)>1)t),
      'findings',(select count(*) from finding));rollback;
    """
    sql=scope_company_sql(sql,ORG)
    value=json.loads(run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres','-d','sikkerheit','-v','ON_ERROR_STOP=1','-c',sql]))
    policy=value.pop('policy')
    value['policyHash']=__import__('hashlib').sha256(json.dumps(policy,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    value['activeCheckIds']=policy['activeCheckIds']
    value['m365Modes']={k:policy['checks'][k]['assessmentMode'] for k in policy['activeCheckIds'] if k.startswith('M365-')}
    value['collectionHourLocal']=policy['m365']['collectionHourLocal']
    app=json.loads(run(['docker','inspect',APP]))[0]
    env=dict(x.split('=',1) for x in app['Config']['Env'] if '=' in x)
    value['runtime']={'imageId':app['Image'],'running':app['State']['Running'],'jobsEnabled':env.get('Jobs__Enabled'),
        'schedulerEnabled':env.get('Jobs__SchedulerEnabled'),'migrateOnStart':env.get('Database__MigrateOnStart')}
    try:value['ready']=request('/ready')['status']
    except (OSError,http.client.HTTPException):value['ready']=None
    value['backup']=json.loads((ROOT/'backups/status.json').read_text())
    service=run(['systemctl','show','sikkerheit-company-pilot-backup.service',
        '--property=ActiveState,SubState,Result,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp']).decode()
    value['backupService']=dict(line.split('=',1) for line in service.splitlines() if '=' in line)
    watch=ROOT/'backups/pilot-watch.json'
    value['storageWatch']=json.loads(watch.read_text()) if watch.exists() else None
    value['capturedAt']=datetime.now(timezone.utc).isoformat()
    return value


def check_scope(value):
    if value['runtime']['imageId']!=IMAGE or value['runtime']['migrateOnStart']!='false':raise ValueError('runtime_scope_changed')
    if value['organizationCount']!=1 or value['organization']!={'id':ORG,'status':'active'}:raise ValueError('organization_scope_changed')
    if value['policyVersion']!=2 or value['connection']['status']!='active' or value['connection']['tenantId']!='0d1a85ad-8071-4d43-bd29-602cebf92fe4':raise ValueError('policy_or_tenant_changed')
    if value['m365Modes']!={'M365-00'+str(n):'informational' for n in range(1,7)} or value['m365AssessedRows']!=0:raise ValueError('assessment_enabled')
    if value['m365DuplicateObservations']!=0:raise ValueError('duplicate_observations')


def save(name,value):
    with (ARTIFACT/(name+'.json')).open('x') as output:json.dump(value,output,indent=2)


def compose(state):
    command=['docker','compose','--env-file',state['app']['envFile'],'--project-name','sikkerheit-test']
    for file in state['app']['composeFiles'].split(','):command+=['--file',file]
    return command


def close():
    context=json.loads((ARTIFACT/'context.json').read_text())
    app=json.loads(run(['docker','inspect',APP]))[0]
    env=dict(x.split('=',1) for x in app['Config']['Env'] if '=' in x)
    if app['Image']!=IMAGE:raise ValueError('new_release_requires_manual_review')
    running=app['State']['Running']
    if env.get('Jobs__Enabled')!='false' or env.get('Jobs__SchedulerEnabled')!='false':
        with (ROOT/'.maintenance.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            command=[*context['closedCommand'],'up','--no-deps','--no-build','--pull','never']
            command+=['--detach'] if running else ['--no-start']
            run([*command,'app'],240)
        if running:wait_ready()
    result=metadata()
    if result['runtime']['jobsEnabled']!='false' or result['runtime']['schedulerEnabled']!='false':raise ValueError('close_not_confirmed')
    (ARTIFACT/'closed-confirmation.json').write_text(json.dumps(result,indent=2))
    return {'closed':True,'appWasRunning':running,'state':result}


def activate():
    if ARTIFACT.exists():raise ValueError('existing_observation_inspect_before_retry')
    if datetime.now(timezone.utc)>=DEADLINE:raise ValueError('pilot_deadline_passed')
    before=snapshot();value=metadata();check_scope(value)
    if before['app']['jobsEnabled']!='false' or before['app']['schedulerEnabled']!='false':raise ValueError('expected_closed_runtime')
    if any(j['state'] in ('queued','running','failed') for j in value['jobs']):raise ValueError('pending_or_failed_jobs')
    if len(value['runs'])!=2 or any(r['state']!='completed' for r in value['runs']):raise ValueError('two_manual_baselines_required')
    guard=json.loads(run(['/usr/bin/python3','-I','/opt/sikkerheit/tools/vps/pilot_watch.py','--root',str(ROOT)],180))
    if guard.get('healthy') is not True:raise ValueError('storage_guard_closed')
    if not all(run(['systemctl','is-active','sikkerheit-company-pilot-'+name+'.timer']).strip()==b'active' for name in ['backup','watch','end']):
        raise ValueError('storage_timer_inactive')
    files=before['app']['composeFiles'].split(',')
    if not files[-1].endswith('compose.company-m365.closed.json'):raise ValueError('unexpected_closed_overlay')
    ARTIFACT.mkdir(mode=0o700)
    save('before',before);save('before-metadata',value);save('storage-guard',guard)
    closed=compose(before)
    overlay=ARTIFACT/'compose.observation.json'
    overlay.write_text(json.dumps({'services':{'app':{'environment':{'Jobs__Enabled':'true','Jobs__SchedulerEnabled':'true'}}}}))
    scheduled=[*closed,'--file',str(overlay)]
    first=json.loads(run([*closed,'--profile','maintenance','config','--format','json']))
    second=json.loads(run([*scheduled,'--profile','maintenance','config','--format','json']))
    second['services']['app']['environment'].update({'Jobs__Enabled':'false','Jobs__SchedulerEnabled':'false'})
    if first!=second:raise ValueError('change_wider_than_workers_and_schedule')
    save('context',{'closedCommand':closed,'scheduledCommand':scheduled,'stopAt':DEADLINE.isoformat()})
    (ARTIFACT/'control.py').write_text(Path(__file__).read_text())
    service='[Unit]\nDescription=Close only approved Sikkerheit M365 observation\nAfter=docker.service\n[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=5min\nExecStart=/usr/bin/python3 -I '+str(ARTIFACT/'control.py')+' close\n'
    timer='[Unit]\nDescription=End company M365 observation before storage expiry\n[Timer]\nOnCalendar=2026-11-05 08:30:00 UTC\nPersistent=true\nUnit='+UNIT+'.service\n[Install]\nWantedBy=timers.target\n'
    paths=[]
    for suffix,contents in [('service',service),('timer',timer)]:
        path=Path('/etc/systemd/system')/(UNIT+'.'+suffix)
        with path.open('x') as output:output.write(contents)
        path.chmod(0o644);paths.append(str(path))
    run(['systemd-analyze','verify',*paths])
    run(['systemctl','daemon-reload'])
    run(['systemctl','enable','--now',UNIT+'.timer'])
    # Escrow operational changes into the existing backed-up root; no credentials are copied here.
    escrow=ROOT/'offline-material/company-m365-observation-20261022';escrow.mkdir(mode=0o700)
    for name in ['control.py','context.json','compose.observation.json']:
        (escrow/name).write_bytes((ARTIFACT/name).read_bytes())
    run(['systemctl','start','sikkerheit-company-pilot-backup.service'],240)
    wait_ready()
    try:
        with (ROOT/'.maintenance.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            run([*scheduled,'config','--quiet'])
            run([*scheduled,'up','--detach','--no-deps','--no-build','--pull','never','app'],240)
        wait_ready()
        after=snapshot();current=metadata();check_scope(current)
        for key in ['protectedFileHashes','networks']:
            if before[key]!=after[key]:raise ValueError('protected_state_changed_'+key)
        old_neighbors={k:v for k,v in before['containers'].items() if k!='/'+APP}
        new_neighbors={k:v for k,v in after['containers'].items() if k!='/'+APP}
        if old_neighbors!=new_neighbors:raise ValueError('neighbor_changed')
        for key in ['organizationHash','policyHash']:
            if before['database'][key]!=after['database'][key]:raise ValueError('organization_or_policy_changed')
        if current['runtime']['jobsEnabled']!='true' or current['runtime']['schedulerEnabled']!='true':raise ValueError('schedule_not_active')
        save('activation-result',{'state':current,'neighborsPreserved':len(old_neighbors),'protectedStatePreserved':True,
                                 'onlyChangedRuntimeFlags':['Jobs__Enabled','Jobs__SchedulerEnabled']})
        return {'activated':True,'state':current,'neighborsPreserved':len(old_neighbors),'stopAt':DEADLINE.isoformat()}
    except BaseException:
        close();raise


os.umask(0o077)
mode=sys.argv[1]
if mode=='activate':result=activate()
elif mode=='close':result=close()
elif mode=='status':
    result={'state':metadata(),'cutoff':run(['systemctl','show',UNIT+'.timer','--property=ActiveState,NextElapseUSecRealtime']).decode() if ARTIFACT.exists() else None}
else:raise ValueError('unknown_mode')
print(json.dumps(result))
