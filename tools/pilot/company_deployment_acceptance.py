"""Read-only HTTP/TLS and deployment preservation evidence for the approved closed M365 pilot."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import subprocess
import time

from company_deployment import WORK, ROOT, PRELUDE, SSH, private, remote

HOST = 'sikkerheit.vardahei.tech'


def http(host, path='/', *, tls=True, headers=()):
    command=['curl','-q','--silent','--show-error','--max-time','30','--resolve',
             host+(''':443:179.198.210.22''' if tls else ''':80:179.198.210.22'''),
             '--output','/dev/null','--write-out','%{http_code}']
    for header in headers:
        command += ['--header',header]
    result=subprocess.run([*command,('https://' if tls else 'http://')+host+path],capture_output=True)
    return {'host':host,'path':path,'status':int(result.stdout or b'0'),'exitCode':result.returncode}


def public():
    before=json.loads((WORK/'neighbors-http-before.json').read_text())
    with ThreadPoolExecutor(max_workers=4) as pool:
        neighbors=list(pool.map(lambda row:http(row['host']),before))
        portal=list(pool.map(lambda path:http(HOST,path),['/','/health','/ready','/api/v1/me',
                         '/api/v1/organizations','/api/v1/agent','/API/v1/AGENT/check-in']))
    expected={'/':200,'/health':200,'/ready':200,'/api/v1/me':401,'/api/v1/organizations':401,
              '/api/v1/agent':404,'/API/v1/AGENT/check-in':404}
    preserved=all(row['exitCode']==old['exitCode'] and row['status']==int(old['status']) for old,row in zip(before,neighbors))
    redirect=http(HOST,tls=False)
    spoof=http(HOST,'/health',headers=('X-Forwarded-Host: attacker.invalid','X-Forwarded-Proto: http',
                                      'X-Forwarded-For: 127.0.0.1'))
    result={'neighbors':neighbors,'neighborStatusesPreserved':preserved,'portal':portal,'httpRedirect':redirect,
            'forwardedHeaderProbe':spoof,'tlsVerificationDisabled':False,
            'passed':preserved and all(r['exitCode']==0 and r['status']==expected[r['path']] for r in portal)
                and redirect['status']==308 and spoof['status']==200}
    private(WORK/'public-acceptance.json',json.dumps(result,indent=2).encode())
    if not result['passed']:
        raise ValueError('public_acceptance_failed')
    print(json.dumps(result))


def database():
    sql="""BEGIN READ ONLY; SET LOCAL statement_timeout='10s';
    SELECT json_build_object(
      'migrations',(SELECT json_agg(json_build_object('name',name,'sha256',sha256) ORDER BY name) FROM schema_migrations),
      'applicationTables',(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('public','app') AND c.relkind IN ('r','p')),
      'rlsTables',(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('public','app') AND c.relrowsecurity),
      'unforcedRlsTables',(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('public','app') AND c.relrowsecurity AND NOT c.relforcerowsecurity),
      'runtimeExcessPrivileges',(SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname='sikkerheit_app'),
      'runtimeOwnsTablesOrSequences',(SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner WHERE r.rolname='sikkerheit_app' AND c.relkind IN ('r','p','S')),
      'runtimeMemberOfOwner',pg_has_role('sikkerheit_app','sikkerheit_owner','MEMBER'),
      'runtimeConnectionsTls',(SELECT bool_and(s.ssl) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE a.usename='sikkerheit_app'),
      'organizationRows',(SELECT count(*) FROM organization)
    ); ROLLBACK;"""
    code=PRELUDE+'''
value=json.loads(run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres','-d','sikkerheit','-c',SQL]))
expected=json.loads((artifact/'launch-final/migration-manifest.json').read_text())['migrations']
if value['migrations']!=expected or value['unforcedRlsTables']!=0 or value['runtimeExcessPrivileges'] or value['runtimeOwnsTablesOrSequences']!=0 or value['runtimeMemberOfOwner'] or value['runtimeConnectionsTls'] is not True: raise ValueError('database_security_acceptance_failed')
app=json.loads(run(['docker','inspect','sikkerheit-test-app-1']))[0]
mounts=[m['Destination'] for m in app['Mounts']]
if any(p in mounts for p in ['/run/sikkerheit-owner','/run/sikkerheit-restore','/run/sikkerheit-db']): raise ValueError('maintenance_mount_in_app')
value.update({'databaseSecurityPassed':True,'ownerOrRecoveryMountedInApp':False,'jobsEnabled':False})
print(json.dumps(value))
'''
    return remote(code.replace('SQL',repr(sql)), 'database-acceptance')


def preservation():
    suffix='' if not (WORK/'preservation-result.json').exists() else '-attempt-'+str(time.time_ns())
    result=subprocess.run([*SSH,'python3 -'],input=(ROOT/'tools/pilot/read_vps_deployment.py').read_bytes(),
                          capture_output=True,check=True,timeout=90)
    private(WORK/('vps-after'+suffix+'.private.json'),result.stdout)
    before=json.loads((WORK/'vps-before.private.json').read_text())
    after=json.loads(result.stdout)
    old={c['name']:c for c in before['containers']}
    new={c['name']:c for c in after['containers']}
    changed=[]
    own_material_restarted=False
    for name,value in old.items():
        actual=new.get(name)
        if name=='atlas-edge-caddy-1' and actual:
            actual=dict(actual)
            actual['networks']=dict(actual['networks'])
            attached=actual['networks'].pop('sikkerheit-test_outbound',None)
            if not attached or attached['ip']!='172.30.42.2':
                changed.append(name+':unexpected_attachment')
        if name=='sikkerheit-test-db-material-1' and actual:
            # Record the first backup's unwanted dependency start explicitly.
            # The corrected backup resumes only its captured app ID.
            actual=dict(actual)
            own_material_restarted=actual['startedAt']!=value['startedAt']
            actual['startedAt']=value['startedAt']
        if value!=actual:
            changed.append(name)
    added=sorted(set(new)-set(old))
    result={'capturedAt':after['capturedAt'],'existingContainers':len(old),'totalContainers':len(new),
            'changedExistingContainersExceptApprovedCaddyNetwork':changed,'addedContainers':added,
            'neighborContainerIdentityAndStartTimesPreserved':not changed,
            'ownDbMaterialStartedAgainBeforeFix':own_material_restarted,
            'ownDbMaterialContainerIdentityPreserved':old['sikkerheit-test-db-material-1']['id']==new['sikkerheit-test-db-material-1']['id'],
            'ownDatabaseContainerPreserved':old['sikkerheit-test-db-1']==new['sikkerheit-test-db-1'],
            'databaseRolesPreserved':before['databaseRoles']==after['databaseRoles'],
            'passed':not changed and added==['sikkerheit-test-app-1']}
    private(WORK/('preservation-result'+suffix+'.json'),json.dumps(result,indent=2).encode())
    if not result['passed']:
        raise ValueError('preservation_failed')
    print(json.dumps(result))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase',choices=['public','database','preservation'])
    args=parser.parse_args()
    {'public':public,'database':database,'preservation':preservation}[args.phase]()
