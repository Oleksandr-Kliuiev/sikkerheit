"""Read-only sanitized metadata after owner MFA and UI company onboarding; no session/token data."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess

from company_deployment import ROOT, SSH, private

WORK = ROOT / '.dev/company-m365-first-connection-20261022'
ORG = '01a16311-1796-750c-907d-f878392c5bb2'


def main():
    WORK.mkdir(mode=0o700, exist_ok=True)
    sql = """BEGIN READ ONLY; SET LOCAL statement_timeout='10s';
SELECT json_build_object(
 'organizationCount',(SELECT count(*) FROM organization),
 'organizationId','ORG',
 'policy',(SELECT json_build_object('version',version,'configuration',configuration) FROM policy_revision WHERE organization_id='ORG' ORDER BY version DESC LIMIT 1),
 'tenant',(SELECT json_build_object('status',status,'tenantId',entra_tenant_id,'tenantDisplayName',tenant_display_name,'domain',primary_domain,'allowCompanyTenant',allow_company_tenant,'lastCollectedAt',last_collected_at) FROM tenant_connection WHERE organization_id='ORG'),
 'runs',(SELECT coalesce(json_agg(json_build_object('id',id,'trigger',trigger,'state',state,'startedAt',started_at,'completedAt',completed_at)),'[]') FROM collection_run WHERE organization_id='ORG'),
 'jobs',(SELECT coalesce(json_agg(json_build_object('type',type,'state',state,'organizationId',organization_id)),'[]') FROM job WHERE state IN ('queued','running')),
 'staffRoles',(SELECT json_agg(roles) FROM staff_user)
); ROLLBACK;""".replace('ORG', ORG)
    code = '''
import json,subprocess
sql=SQL
r=subprocess.run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres','-d','sikkerheit','-c',sql],capture_output=True,check=True)
data=json.loads(r.stdout)
app=json.loads(subprocess.run(['docker','inspect','sikkerheit-test-app-1'],capture_output=True,check=True).stdout)[0]
env=dict(v.split('=',1) for v in app['Config']['Env'] if '=' in v)
data['runtime']={'imageId':app['Image'],'jobsEnabled':env.get('Jobs__Enabled'),'schedulerEnabled':env.get('Jobs__SchedulerEnabled')}
print(json.dumps(data))
'''.replace('SQL', repr(sql))
    result = subprocess.run([*SSH, 'python3 -'], input=code.encode(), capture_output=True, check=True, timeout=45)
    value = json.loads(result.stdout)
    expected = json.loads((ROOT / '.dev/company-m365-pilot-20261021/launch-final/policy-initial.body.json').read_text())['configuration']
    actual = value['policy']['configuration']
    actual['activeCheckIds'] = sorted(actual['activeCheckIds'])
    expected['activeCheckIds'] = sorted(expected['activeCheckIds'])
    report = {'capturedAt': datetime.now(timezone.utc).isoformat(), 'organizationCount': value['organizationCount'],
              'organizationId': ORG, 'policyVersion': value['policy']['version'], 'initialPolicyMatchesPrepared': actual == expected,
              'activeCheckIds': actual['activeCheckIds'], 'tenant': value['tenant'], 'runs': value['runs'],
              'jobs': value['jobs'], 'staffRoles': value['staffRoles'], 'runtime': value['runtime'],
              'noSessionOrTokenValuesRead': True}
    private(WORK / 'connection-readback.json', json.dumps(report, indent=2).encode())
    if not report['initialPolicyMatchesPrepared'] or value['organizationCount'] != 1:
        raise ValueError('policy_or_organization_mismatch')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
