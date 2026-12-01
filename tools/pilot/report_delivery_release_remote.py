"""Candidate12 (report delivery, summary and independent legacy print document): verified local restore,
app-only update and retained company cutoff. No migration: the schema stays at 0010, the rows and columns of every table
must stay equal, and the portal must send the candidate's CSP. Runs on the VPS only with the owner's explicit consent."""
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time

ROOT=Path('/srv/sikkerheit-test')
HERE=Path('/srv/sikkerheit-test-artifacts/report-delivery-20261027-c12r1')
TIMER='sikkerheit-report-delivery-c12r1-rollback'
RELEASE=Path('/opt/sikkerheit/releases/report-delivery-20261027-candidate12r1')
ENTRYPOINT=Path(__file__).resolve()
ESCROW=ROOT/'offline-material/report-delivery-20261027-retry01'
APP='sikkerheit-test-app-1'
DB='sikkerheit-test-db-1'
OLD='sha256:432e254854f9258561eb2bae795ad2d259e5f2e26951777cdf9bb68f76fe8732'
COMPANY='01a16311-1796-750c-907d-f878392c5bb2'
os.umask(0o077)


def save(name,value):(HERE/(name+'.json')).write_text(json.dumps(value,indent=2)+'\n')


def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


def run(args,timeout=120,check=True):
    r=subprocess.run(args,capture_output=True,timeout=timeout)
    if check and r.returncode:
        (HERE/('error-'+str(time.time_ns())+'.private')).write_bytes(r.stdout+r.stderr)
        raise RuntimeError('Command failed: '+args[0])
    return r


def inspect():return json.loads(run(['docker','inspect',APP]).stdout)[0]


def query(sql, database="sikkerheit"):
    return json.loads(run(['docker','exec',DB,'psql','-X','-qAt','-U','postgres','-d',database,'-v','ON_ERROR_STOP=1','-c',
        "begin read only;set local statement_timeout='20s';"+sql+';rollback;']).stdout)


def columns(database="sikkerheit"):
    return query("select json_object_agg(t.tablename,(select json_agg(a.attname::text order by a.attnum) from pg_attribute a"
        " where a.attrelid=format('public.%I',t.tablename)::regclass and a.attnum>0 and not a.attisdropped))"
        " from pg_tables t where t.schemaname='public' and t.tablename<>'schema_migrations'",database)


def rows(database="sikkerheit",cols=None):
    # Hash the given columns of each table: an expand-only migration adds columns, and a whole row then reads differently.
    selects=[]
    for name,names in sorted((cols or columns(database)).items()):
        assert re.fullmatch('[a-z_]+',name) and all(re.fullmatch('[a-z0-9_]+',c) for c in names)
        value='row_to_json(t)::text'
        selects.append("select '"+name+"' as name,count(*) as count,md5(coalesce(string_agg("+value+",'' order by "+value+"),'')) as hash"
            " from (select "+','.join('"'+c+'"' for c in names)+' from public.'+name+') t')
    return query("select json_object_agg(name,json_build_object('count',count,'hash',hash)) from ("+' union all '.join(selects)+') t',database)


def ready(wait=True):
    for _ in range(45 if wait else 1):
        try:
            c=http.client.HTTPConnection('127.0.0.1',18080,timeout=10)
            c.request('GET','/ready',headers={'Host':'sikkerheit.vardahei.tech'});r=c.getresponse();r.read();c.close()
            if r.status==200:return 200
        except (OSError,http.client.HTTPException):pass
        if wait:time.sleep(1)
    raise RuntimeError('Application is not ready')


def policy():
    c=http.client.HTTPConnection('127.0.0.1',18080,timeout=10)
    c.request('GET','/',headers={'Host':'sikkerheit.vardahei.tech'});r=c.getresponse();r.read();c.close()
    if r.status!=200:raise RuntimeError('Portal page did not answer 200')
    return r.getheader('Content-Security-Policy')


def portal_files():
    data=run(['docker','exec',APP,'find','/app/wwwroot','-type','f','-exec','sha256sum','{}','+']).stdout.decode()
    return {p.removeprefix('/app/wwwroot/'):h for h,p in (line.split() for line in data.splitlines())}


def snapshot():
    a=inspect();env=dict(x.split('=',1) for x in a['Config']['Env'] if '=' in x)
    containers=json.loads(run(['docker','inspect',*run(['docker','ps','-aq']).stdout.decode().split()]).stdout)
    paths=[Path('/etc/atlas-edge/Caddyfile'),ROOT/'config/appsettings.vps.json']
    paths += [p for d in ['certificates','runtime-secrets','db-secrets','restore-credentials','maintenance-secrets'] for p in (ROOT/d).rglob('*') if p.is_file()]
    for item in Path('/etc/systemd/system').glob('sikkerheit-company-pilot-*'):
        paths += [item] if item.is_file() else [p for p in item.rglob('*') if p.is_file()]
    return {'image':a['Image'],'appId':a['Id'],'env':sorted(a['Config']['Env']),'labels':a['Config']['Labels'],
        'jobs':env.get('Jobs__Enabled'),'scheduler':env.get('Jobs__SchedulerEnabled'),'migrate':env.get('Database__MigrateOnStart'),
        'mounts':sorted([m['Source'],m['Destination'],m['RW']] for m in a['Mounts']),
        'neighbors':{c['Name']:{'id':c['Id'],'start':c['State']['StartedAt'],'status':c['State']['Status'],'image':c['Image']}
                     for c in containers if c['Name']!='/'+APP},
        'networks':json.loads(run(['docker','network','inspect',*run(['docker','network','ls','-q']).stdout.decode().split()]).stdout),
        'protectedHashes':{str(p):sha(p) for p in paths},
        'migrations':query('select json_agg(json_build_object(\'name\',name,\'sha256\',sha256) order by name) from schema_migrations'),
        'rows':rows(),'backup':json.loads((ROOT/'backups/status.json').read_text())}


def command(labels):
    args=['docker','compose','--env-file',labels['com.docker.compose.project.environment_file'],'--project-name','sikkerheit-test']
    for file in labels['com.docker.compose.project.config_files'].split(','):args+=['--file',file]
    return args


def normalized_networks(value):
    # App ID changes; all network configuration and foreign endpoints must remain exact.
    out=json.loads(json.dumps(value))
    for network in out:
        network['Containers']={key:item for key,item in network.get('Containers',{}).items() if item['Name']!=APP}
    return sorted(out,key=lambda n:n['Id'])


def preserve(a,b):
    for key in ['env','mounts','jobs','scheduler','migrate','neighbors','protectedHashes']:
        if a[key]!=b[key]:raise RuntimeError('Deployment preservation failed: '+key)
    if normalized_networks(a['networks'])!=normalized_networks(b['networks']):raise RuntimeError('Network drift')
    if a['migrations']!=b['migrations'] or len(b['migrations'])!=10:raise RuntimeError('Unexpected migrations')


def extract(path,target):
    with tarfile.open(path) as archive:
        for item in archive.getmembers():
            p=Path(item.name)
            if p.is_absolute() or '..' in p.parts or not (item.isfile() or item.isdir()):raise ValueError('Unsafe artifact')
        archive.extractall(target,filter='data')


def deploy():
    if (HERE/'before.json').exists():raise RuntimeError('Already attempted; inspect evidence before retry')
    extract(HERE/'deployment.tar',HERE);identity=json.loads((HERE/'identity.json').read_text())
    assert identity['previousImageId']==OLD
    for name,digest in identity['artifacts'].items():assert sha(HERE/name)==digest
    if RELEASE.exists():
        assert sha(RELEASE/'source-manifest.json')==identity['sourceManifestSha256']
    else:
        RELEASE.mkdir(mode=0o755);extract(HERE/'source-candidate.tar.gz',RELEASE)
    assert sha(RELEASE/'source-manifest.json')==identity['sourceManifestSha256']
    for item in json.loads((RELEASE/'source-manifest.json').read_text())['files']:assert sha(RELEASE/item['path'])==item['sha256']
    run(['docker','load','--input',str(HERE/'image-candidate.tar.gz')],240)
    image=json.loads(run(['docker','image','inspect',identity['image']]).stdout)[0]
    assert image['Id']==identity['imageId'] and image['Architecture']=='amd64'
    before=snapshot();save('before',before);assert before['image']==OLD
    save('policy-before',{'portalPolicy':policy()})
    assert before['jobs']=='true' and before['scheduler']=='true' and before['migrate']=='false' and len(before['migrations'])==10
    assert before['migrations'][-1]=={'name':identity['migration'],'sha256':identity['migrationSha256']}
    for row in before['migrations']:assert sha(RELEASE/'src/Sikkerheit.Host/Data/Migrations'/row['name'])==row['sha256']
    base=command(before['labels']);save('base-command',base)
    overlay=HERE/'compose.image.json';overlay.write_text(json.dumps({'services':{name:{'image':identity['image']} for name in ['app','migrate']}}))
    new=[*base,'--file',str(overlay)]
    a=json.loads(run([*base,'--profile','maintenance','config','--format','json']).stdout)
    b=json.loads(run([*new,'--profile','maintenance','config','--format','json']).stdout)
    for name in ['app','migrate']:b['services'][name]['image']=a['services'][name]['image']
    if a!=b:raise RuntimeError('Compose changes exceed image')
    save('rollback',{'command':[*base,'up','--detach','--no-deps','--no-build','--pull','never','app'],
        'previousImage':OLD,'databaseRestoreOnLive':False})
    with (ROOT/'.maintenance.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        now=snapshot()
        for key in ['image','env','mounts','neighbors','protectedHashes']:
            if now[key]!=before[key]:raise RuntimeError('Baseline drift before deployment: '+key)
        running=query("select json_build_object('running',(select count(*) from job where state='running'))")
        if running['running']:raise RuntimeError('Running job; wait without interrupting it')
        run(['systemd-run','--unit='+TIMER,'--on-active=10m','--timer-property=AccuracySec=1s',
             '/usr/bin/python3','-I',str(ENTRYPOINT),'rollback'])
        run(['docker','stop','--time','60',APP]);cols=columns();original_rows=rows(cols=cols);save('before-migration-rows',original_rows)
        try:
            local_backup(original_rows,cols)
            run([*new,'--profile','maintenance','run','--rm','--no-deps','--pull','never','migrate'],240)
            after_migration=rows(cols=cols);save('after-migration-rows',after_migration)
            if original_rows!=after_migration:raise RuntimeError('Migration changed existing rows')
            # No new migration: the migrate step must leave the schema as it was.
            if columns()!=cols:raise RuntimeError('Schema changed although no migration is new')
            metadata=query("select json_build_object('count',(select count(*) from schema_migrations))")
            if metadata['count']!=10:raise RuntimeError('Expected exactly the ten migrations')
            update_operator(identity['imageId'],overlay)
            run([*new,'up','--detach','--no-deps','--no-build','--pull','never','app'],180);ready()
            after=snapshot();preserve(before,after)
            assert after['image']==identity['imageId']
            if policy()!=identity['portalPolicy']:raise RuntimeError('Portal CSP differs from the candidate')
            for name,key in [('Sikkerheit.Host.dll','hostAssemblySha256'),('Sikkerheit.Contracts.dll','contractsAssemblySha256')]:
                assert run(['docker','exec',APP,'sha256sum','/app/'+name]).stdout.decode().split()[0]==identity[key]
            if portal_files()!=identity['portalFiles']:raise RuntimeError('Portal bytes differ from the frozen candidate')
            save('after',after)
        except BaseException:
            restore_operator()
            run([*base,'up','--detach','--no-deps','--no-build','--pull','never','app'],180);ready()
            save('rollback-executed',{'image':inspect()['Image'],'ready':200})
            run(['systemctl','stop',TIMER+'.timer']);raise
        escrow=ESCROW;escrow.mkdir(mode=0o700)
        for name in ['identity.json','source-candidate.tar.gz','compose.image.json']:shutil.copyfile(HERE/name,escrow/name)
        shutil.copyfile(RELEASE/'source-manifest.json',escrow/'source-manifest.json')
        result={'deployed':True,'image':identity['imageId'],'previousImage':OLD,'migrations':10,'existingTablesPreserved':len(original_rows),
            'companyCutoffPreserved':True,'neighborsPreserved':len(after['neighbors']),'jobs':after['jobs'],
            'scheduler':after['scheduler'],'ready':200,'imageOnlyComposeChange':True,'migration':None,
            'portalFilesVerified':len(identity['portalFiles']),'portalPolicy':identity['portalPolicy']}
        save('deployment-result',result);run(['systemctl','stop',TIMER+'.timer']);return result


def final():
    before=json.loads((HERE/'before.json').read_text());identity=json.loads((HERE/'identity.json').read_text());after=snapshot();preserve(before,after)
    assert after['image']==identity['imageId'];ready();assert policy()==identity['portalPolicy'];save('final',after)
    assert portal_files()==identity['portalFiles']
    return {'image':after['image'],'ready':200,'neighborsPreserved':len(after['neighbors']),'protectedFilesPreserved':True,'jobs':after['jobs'],'scheduler':after['scheduler'],'migrations':10,
        'portalFilesVerified':len(identity['portalFiles']),'portalPolicy':identity['portalPolicy']}



OPERATOR=Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation')


def write_in_place(path,data):
    with path.open('wb') as f:f.write(data);f.flush();os.fsync(f.fileno())


def update_operator(image,overlay):
    source=(OPERATOR/'control.py').read_text();context=json.loads((OPERATOR/'context.json').read_text())
    if "IMAGE='"+OLD+"'" not in source or 'sql=scope_company_sql(sql,ORG)' not in source:raise RuntimeError('Unexpected company operator')
    previous={name:(OPERATOR/name).read_text() for name in ('control.py','context.json')};save('operator-baseline',previous)
    timer=run(['systemctl','show','sikkerheit-company-m365-observation-end.timer','--property=ActiveState,NextElapseUSecRealtime']).stdout
    updated=json.loads(json.dumps(context))
    for key in ('closedCommand','scheduledCommand'):
        updated[key].extend(['--file',str(overlay)])
        old=json.loads(run([*context[key],'config','--format','json']).stdout)
        new=json.loads(run([*updated[key],'config','--format','json']).stdout)
        test=json.loads(json.dumps(old));test['services']['app']['image']=new['services']['app']['image']
        if test!=new:raise RuntimeError('Future company command changes beyond image')
    revised=source.replace("IMAGE='"+OLD+"'", "IMAGE='"+image+"'");compile(revised,'control.py','exec')
    write_in_place(OPERATOR/'context.json',(json.dumps(updated,indent=2)+'\n').encode());write_in_place(OPERATOR/'control.py',revised.encode())
    if timer!=run(['systemctl','show','sikkerheit-company-m365-observation-end.timer','--property=ActiveState,NextElapseUSecRealtime']).stdout:raise RuntimeError('Company timer changed')
    save('operator-update',{'image':image,'commands':2,'stopAt':updated['stopAt'],'timerUnchanged':True,'companyScopePreserved':True})


def restore_operator():
    path=HERE/'operator-baseline.json'
    if path.exists():
        for name,data in json.loads(path.read_text()).items():write_in_place(OPERATOR/name,data.encode())


def local_backup(expected,cols):
    backup=HERE/'local-backup';backup.mkdir(mode=0o700)
    dump=backup/'database.dump'
    with dump.open('xb') as output:
        p=subprocess.run(['docker','exec',DB,'pg_dump','-U','postgres','-d','sikkerheit','-Fc'],stdout=output,stderr=subprocess.PIPE,timeout=180)
    if p.returncode:raise RuntimeError('Local pg_dump failed')
    paths=[ROOT/'config',ROOT/'certificates',ROOT/'runtime-secrets',ROOT/'db-secrets',ROOT/'keyring',ROOT/'offline-material']
    with tarfile.open(backup/'configuration.tar.gz','x:gz') as out:
        for path in paths:
            if path.exists():out.add(path,arcname=path.relative_to(ROOT).as_posix(),recursive=True)
    database='portal_verify_'+str(time.time_ns());run(['docker','exec',DB,'createdb','-U','postgres',database])
    try:
        with dump.open('rb') as input_:
            p=subprocess.run(['docker','exec','-i',DB,'pg_restore','-U','postgres','--exit-on-error','-d',database],stdin=input_,capture_output=True,timeout=180)
        if p.returncode:raise RuntimeError('Local restore failed')
        if rows(database,cols)!=expected:raise RuntimeError('Restored row hashes differ')
        save('local-backup-proof',{'databaseSha256':sha(dump),'configurationSha256':sha(backup/'configuration.tar.gz'),'restoredTables':len(expected),'rowHashesEqual':True,'destination':'same VPS private directory','offsiteTransfer':False})
    finally:run(['docker','exec',DB,'dropdb','-U','postgres',database])


if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='deploy':value=deploy()
    elif mode=='final':value=final()
    elif mode=='rollback':
        restore_operator();rollback=json.loads((HERE/'rollback.json').read_text());run(rollback['command'],180);ready()
        value={'rolledBack':True,'image':inspect()['Image'],'ready':200}
        try:value['portalPolicy']=policy()
        except (OSError,RuntimeError,http.client.HTTPException):value['portalPolicy']=None
        save('emergency-rollback',value)
    else:raise ValueError('Unknown mode')
    print(json.dumps(value))
