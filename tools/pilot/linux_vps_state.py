"""Read-only PostgreSQL evidence for the single owned Linux VPS organization."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
from uuid import UUID

ROOT = Path(__file__).resolve().parents[2]
COMPANY = '01a16311-1796-750c-907d-f878392c5bb2'


def capture(work, phase):
    lab = json.loads((work / 'lab.json').read_text())
    org = str(UUID(lab['organizationId']))
    if org == COMPANY or lab['platform'] != 'linux':
        raise ValueError('Own Linux laboratory required')
    sql = """begin isolation level repeatable read read only;set local statement_timeout='10s';
select json_build_object(
'organization',(select json_build_object('id',id,'name',name,'status',status) from organization where id=ORG),
'policies',(select json_agg(json_build_object('version',version,'configuration',configuration) order by version) from policy_revision where organization_id=ORG),
'keys',(select coalesce(json_agg(json_build_object('id',id,'label',label,'revokedAt',revoked_at)),'[]') from enrollment_key where organization_id=ORG),
'devices',(select coalesce(json_agg(json_build_object('id',id,'platform',platform,'status',status,'installationId',installation_id,'keyThumbprint',key_thumbprint,
'keyProtection',key_protection,'agentVersion',agent_version,'configSchemaVersion',config_schema_version,'lastAcceptedSequence',last_accepted_sequence,
'lastSeenAt',last_seen_at,'telemetry',telemetry,'supportedCheckIds',supported_check_ids,'capabilitiesObservedAt',capabilities_observed_at)),'[]') from device where organization_id=ORG),
'batches',(select coalesce(json_agg(json_build_object('id',id,'deviceId',device_id,'scanId',scan_id,'sequence',sequence,'payloadHash',payload_hash,'policyVersion',policy_version,'receivedAt',received_at) order by received_at),'[]') from scan_batch where organization_id=ORG),
'observations',(select coalesce(json_agg(json_build_object('scanBatchId',scan_batch_id,'checkId',check_id,'collectionStatus',collection_status,'reasonCode',reason_code,'observedAt',observed_at,'evidence',evidence) order by observed_at,check_id),'[]') from observation where organization_id=ORG and source='agent'),
'assessments',(select coalesce(json_agg(json_build_object('checkId',check_id,'assessmentMode',assessment_mode,'result',result)),'[]') from assessment where organization_id=ORG and check_id like 'LIN-%'),
'otherNativeAssessments',(select count(*) from assessment where organization_id=ORG and (check_id like 'WIN-%' or check_id like 'MAC-%' or check_id in ('SYS-002','SYS-003'))),
'scanRequests',(select coalesce(json_agg(json_build_object('id',id,'deviceId',device_id,'state',state,'createdAt',created_at,'expiresAt',expires_at)),'[]') from scan_request where organization_id=ORG),
'sessions',(select count(*) from agent_session where organization_id=ORG),
'activeTenantConnections',(select count(*) from tenant_connection where organization_id=ORG and status='active'),
'graphObservations',(select count(*) from observation where organization_id=ORG and source='graph'),
'findings',(select count(*) from finding where organization_id=ORG));rollback;""".replace('ORG', "'" + org + "'")
    code = "import subprocess;print(subprocess.run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres','-d','sikkerheit','-v','ON_ERROR_STOP=1','-c'," + repr(sql) + "],capture_output=True,check=True,timeout=30).stdout.decode(),end='')"
    result = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps',
        'python3 -c ' + shlex.quote(code)], capture_output=True, timeout=45)
    (work / (phase + '.stdout.private')).write_bytes(result.stdout)
    (work / (phase + '.stderr.private')).write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError('Scoped read failed: ' + phase)
    value = json.loads(result.stdout)
    (work / (phase + '.json')).write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps({'phase': phase, 'status': value['organization']['status'], 'devices': len(value['devices']),
        'batches': len(value['batches']), 'observations': len(value['observations']), 'assessments': len(value['assessments']),
        'sessions': value['sessions'], 'activeTenantConnections': value['activeTenantConnections'], 'graphObservations': value['graphObservations']}))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase')
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve(strict=True)
    if work.parent != ROOT / '.dev' or work.name != 'linux-agent-20261024' or not args.phase.replace('-', '').isalnum():
        raise ValueError('Private Linux workspace/phase required')
    capture(work, args.phase)
