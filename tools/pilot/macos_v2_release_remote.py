"""App-only VPS upgrade with additive migration, rollback image, row preservation and offsite backup."""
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
HERE=Path('/srv/sikkerheit-test-artifacts/macos-v2-20261024')
RELEASE=Path('/opt/sikkerheit/releases/macos-v2-20261024-candidate05')
APP='sikkerheit-test-app-1'
DB='sikkerheit-test-db-1'
OLD='sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3'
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


def query(sql):
    return json.loads(run(['docker','exec',DB,'psql','-X','-qAt','-U','postgres','-d','sikkerheit','-v','ON_ERROR_STOP=1','-c',
        "begin read only;set local statement_timeout='20s';"+sql+';rollback;']).stdout)


def rows():
    tables=query("select json_agg(tablename order by tablename) from pg_tables where schemaname='public' and tablename<>'schema_migrations'")
    selects=[]
    for name in tables:
        assert re.fullmatch('[a-z_]+',name)
        value="(to_jsonb(t)-'supported_check_ids'-'capabilities_observed_at')::text" if name=='device' else 'row_to_json(t)::text'
        selects.append("select '"+name+"' as name,count(*) as count,md5(coalesce(string_agg("+value+",'' order by "+value+"),'')) as hash from public."+name+' t')
    return query("select json_object_agg(name,json_build_object('count',count,'hash',hash)) from ("+' union all '.join(selects)+') t')


def ready(wait=True):
    for _ in range(45 if wait else 1):
        try:
            c=http.client.HTTPConnection('127.0.0.1',18080,timeout=10)
            c.request('GET','/ready',headers={'Host':'sikkerheit.vardahei.tech'});r=c.getresponse();r.read();c.close()
            if r.status==200:return 200
        except (OSError,http.client.HTTPException):pass
        if wait:time.sleep(1)
    raise RuntimeError('Application is not ready')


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
    if a['migrations']!=b['migrations'][:7] or len(b['migrations'])!=8:raise RuntimeError('Unexpected migrations')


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
    assert before['jobs']=='true' and before['scheduler']=='true' and before['migrate']=='false' and len(before['migrations'])==7
    for row in before['migrations']:assert sha(RELEASE/'src/Sikkerheit.Host/Data/Migrations'/row['name'])==row['sha256']
    base=command(before['labels']);save('base-command',base)
    overlay=HERE/'compose.image.json';overlay.write_text(json.dumps({'services':{name:{'image':identity['image']} for name in ['app','migrate']}}))
    new=[*base,'--file',str(overlay)]
    a=json.loads(run([*base,'--profile','maintenance','config','--format','json']).stdout)
    b=json.loads(run([*new,'--profile','maintenance','config','--format','json']).stdout)
    for name in ['app','migrate']:b['services'][name]['image']=a['services'][name]['image']
    if a!=b:raise RuntimeError('Compose changes exceed image')
    save('rollback',{'command':[*base,'up','--detach','--no-deps','--no-build','--pull','never','app'],
        'previousImage':OLD,'retainAdditive0008':True,'databaseRestoreOnLive':False})
    run(['systemctl','start','sikkerheit-company-pilot-backup.service'],300);ready()
    backup=json.loads((ROOT/'backups/status.json').read_text());assert backup['state']=='verified';save('pre-backup',backup)
    with (ROOT/'.maintenance.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        now=snapshot()
        for key in ['image','env','mounts','neighbors','protectedHashes']:
            if now[key]!=before[key]:raise RuntimeError('Baseline drift before deployment: '+key)
        running=query("select json_build_object('running',(select count(*) from job where state='running'))")
        if running['running']:raise RuntimeError('Running job; wait without interrupting it')
        run(['systemd-run','--unit=sikkerheit-macos-v2-rollback','--on-active=10m','--timer-property=AccuracySec=1s',
             '/usr/bin/python3','-I',str(HERE/'macos_v2_release_remote.py'),'rollback'])
        run(['docker','stop','--time','60',APP]);original_rows=rows();save('before-migration-rows',original_rows)
        try:
            run([*new,'--profile','maintenance','run','--rm','--no-deps','--pull','never','migrate'],240)
            after_migration=rows();save('after-migration-rows',after_migration)
            if original_rows!=after_migration:raise RuntimeError('Migration changed existing rows')
            metadata=query("select json_build_object('count',(select count(*) from schema_migrations), 'unknown',(select count(*) from device where supported_check_ids is null and capabilities_observed_at is null),'devices',(select count(*) from device))")
            if metadata['count']!=8 or metadata['unknown']!=metadata['devices']:raise RuntimeError('Legacy capabilities not unknown')
            run([*new,'up','--detach','--no-deps','--no-build','--pull','never','app'],180);ready()
            after=snapshot();preserve(before,after)
            assert after['image']==identity['imageId']
            for name,key in [('Sikkerheit.Host.dll','hostAssemblySha256'),('Sikkerheit.Contracts.dll','contractsAssemblySha256')]:
                assert run(['docker','exec',APP,'sha256sum','/app/'+name]).stdout.decode().split()[0]==identity[key]
            save('after',after)
        except BaseException:
            run([*base,'up','--detach','--no-deps','--no-build','--pull','never','app'],180);ready()
            save('rollback-executed',{'image':inspect()['Image'],'ready':200,'additiveMigrationRetained':True})
            run(['systemctl','stop','sikkerheit-macos-v2-rollback.timer']);raise
        escrow=ROOT/'offline-material/macos-v2-20261024';escrow.mkdir(mode=0o700)
        for name in ['identity.json','source-candidate.tar.gz','compose.image.json']:shutil.copyfile(HERE/name,escrow/name)
        shutil.copyfile(RELEASE/'source-manifest.json',escrow/'source-manifest.json')
        result={'deployed':True,'image':identity['imageId'],'previousImage':OLD,'migrations':8,'existingTablesPreserved':len(original_rows),
            'legacyDevicesCapabilityUnknown':metadata['unknown'],'neighborsPreserved':len(after['neighbors']),'jobs':after['jobs'],
            'scheduler':after['scheduler'],'ready':200,'imageOnlyComposeChange':True,'migration':'0008_agent_capabilities.sql'}
        save('deployment-result',result);run(['systemctl','stop','sikkerheit-macos-v2-rollback.timer']);return result


def final():
    before=json.loads((HERE/'before.json').read_text());identity=json.loads((HERE/'identity.json').read_text());after=snapshot();preserve(before,after)
    assert after['image']==identity['imageId'];ready();save('final',after)
    return {'image':after['image'],'ready':200,'neighborsPreserved':len(after['neighbors']),'protectedFilesPreserved':True,'jobs':after['jobs'],'scheduler':after['scheduler'],'migrations':8}


if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='deploy':value=deploy()
    elif mode=='post-backup':
        run(['systemctl','start','sikkerheit-company-pilot-backup.service'],300);ready()
        backup=json.loads((ROOT/'backups/status.json').read_text());assert backup['state']=='verified';save('post-backup',backup)
        value={'backupState':'verified','snapshotId':backup.get('snapshotId'),'final':final()}
    elif mode=='final':value=final()
    elif mode=='rollback':
        rollback=json.loads((HERE/'rollback.json').read_text());run(rollback['command'],180);ready()
        value={'rolledBack':True,'image':inspect()['Image'],'ready':200,'additiveMigrationRetained':True}
        save('emergency-rollback',value)
    else:raise ValueError('Unknown mode')
    print(json.dumps(value))
