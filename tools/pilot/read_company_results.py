"""Read only the exact first company run and six checks; keep identifiers/facts private."""
from datetime import datetime, timezone
import json
import os
import subprocess

from company_deployment import ROOT, SSH, private

ORG = '01a16311-1796-750c-907d-f878392c5bb2'
RUN = '01a16320-152e-7985-bb6f-f207aeda9bd7'
WORK = ROOT / '.dev/company-m365-result-review-20261022'


def main():
    os.umask(0o077)
    WORK.mkdir(mode=0o700)
    sql = """BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='10s';
SELECT json_build_object(
 'organizationId','ORG',
 'run',(SELECT row_to_json(r) FROM collection_run r WHERE organization_id='ORG' AND id='RUN'),
 'policy',(SELECT json_build_object('version',version,'configuration',configuration) FROM policy_revision WHERE organization_id='ORG' AND version=2),
 'currentPolicyVersion',(SELECT max(version) FROM policy_revision WHERE organization_id='ORG'),
 'allRunsCount',(SELECT count(*) FROM collection_run WHERE organization_id='ORG'),
 'observations',(SELECT json_agg(v ORDER BY v."checkId",v."subjectKey") FROM (
  SELECT o.id AS "observationId",o.check_id AS "checkId",s.key AS "subjectKey",s.display_name AS "subjectLabel",
   o.collection_status AS "collectionStatus",o.reason_code AS "reasonCode",o.evidence,o.observed_at AS "observedAt",
   (SELECT json_build_object('mode',a.assessment_mode,'result',a.result,'reasonCode',a.reason_code,'basis',a.basis_snapshot)
    FROM assessment a WHERE a.organization_id=o.organization_id AND a.observation_id=o.id AND a.assessment_scope='current'
    ORDER BY a.evaluated_at DESC LIMIT 1) AS "storedAssessment"
  FROM observation o JOIN subject s ON (s.organization_id,s.id)=(o.organization_id,o.subject_id)
  WHERE o.organization_id='ORG' AND o.collection_run_id='RUN' AND o.source='graph'
   AND o.check_id IN ('M365-001','M365-002','M365-003','M365-004','M365-005','M365-006')
 )v),
 'pendingJobs',(SELECT count(*) FROM job WHERE state IN ('queued','running')),
 'findingCount',(SELECT count(*) FROM finding WHERE organization_id='ORG')
); ROLLBACK;""".replace('ORG', ORG).replace('RUN', RUN)
    code = '''
import hashlib,json,pathlib,subprocess
r=subprocess.run(['docker','exec','sikkerheit-test-db-1','psql','-X','-v','ON_ERROR_STOP=1','-qAt','-U','postgres','-d','sikkerheit','-c',SQL],capture_output=True,check=True)
value=json.loads(r.stdout)
app=json.loads(subprocess.run(['docker','inspect','sikkerheit-test-app-1'],capture_output=True,check=True).stdout)[0]
env=dict(x.split('=',1) for x in app['Config']['Env'] if '=' in x)
value['runtime']={'imageId':app['Image'],'jobsEnabled':env.get('Jobs__Enabled'),'schedulerEnabled':env.get('Jobs__SchedulerEnabled'),'running':app['State']['Running']}
root=pathlib.Path('/opt/sikkerheit/releases/company-m365-20261022-candidate02')
value['sourceHashes']={p:hashlib.sha256((root/p).read_bytes()).hexdigest() for p in ['src/Sikkerheit.Host/Assessment/Rules.cs','src/Sikkerheit.Host/Assessment/RoleNames.cs','src/Sikkerheit.Host/M365/M365Collector.cs']}
print(json.dumps(value))
'''.replace('SQL', repr(sql))
    result = subprocess.run([*SSH, 'python3 -'], input=code.encode(), capture_output=True, timeout=45)
    private(WORK / 'read.stderr.private', result.stderr)
    if result.returncode:
        raise ValueError('read_stopped_inspect_private_evidence')
    value = json.loads(result.stdout)
    value['capturedAt'] = datetime.now(timezone.utc).isoformat()
    private(WORK / 'facts.private.json', json.dumps(value, indent=2).encode())
    if (value['run']['state'] != 'completed' or len(value['observations']) != 63
            or value['run']['policy_version'] != 2 or value['currentPolicyVersion'] != 2
            or value['allRunsCount'] != 1 or value['pendingJobs'] != 0
            or value['runtime']['jobsEnabled'] != 'false' or value['runtime']['schedulerEnabled'] != 'false'):
        raise ValueError('review_baseline_changed')
    print(json.dumps({'exactFirstRun': RUN, 'observations': len(value['observations']),
                      'policyVersion': 2, 'jobsEnabled': False, 'schedulerEnabled': False,
                      'identifiersAndEvidenceSavedPrivately': True, 'databaseWrites': False}))


if __name__ == '__main__':
    main()
