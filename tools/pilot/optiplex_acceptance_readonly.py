"""Fixed-device minimized SQL acceptance. No writes, scans, tokens or raw key/evidence bodies."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from integration_release_guards import SHA, need
from integration_release_io import IO, private_file, write_new

ORG = '01a1798b-6988-7927-ab5a-52506309858d'
DEVICE = '01a18779-c2da-793a-9c85-01b3dec566ab'


def minimized(value):
    def scalars(obj, fields):
        if obj is None: return None
        need(isinstance(obj, dict), 'metadata_object_required')
        out = {k: obj.get(k) for k in fields.split()}
        need(all(type(v) in (str, int, bool, type(None)) and (not isinstance(v, str) or len(v) <= 256)
                 for v in out.values()), 'bounded_scalar_metadata_required')
        return out
    out = scalars(value, 'organizationId deviceId databaseObservedAt deviceRows crossOrganizationSameDeviceIdRows matchingBatchRows matchingSequenceRows win025ObservationRows win025AssessmentRows deviceProjectionMatchesSelectedBatch')
    maps = {'device': 'status identityState clockStatus agentVersion configSchemaVersion keyProtection keyThumbprintSha256 publicJwkJsonbSha256 installationIdSha256 machineFingerprintHash lastSeenAt lastFullScanAt lastAcceptedSequence projectionSequence projectionCompletedAt capabilitiesArrayValid win025Supported',
            'sessionMetadata': 'unexpiredCount latestSessionChallengeUsedAt',
            'policy': 'version win025Active win025Mode configurationJsonbSha256',
            'batch': 'scanId sequence policyVersion completedAt receivedAt payloadSha256 payloadHashLengthValid isFull clockInconsistent replacedProjection',
            'report': 'id state kind createdAt periodStart periodEnd snapshotVersion snapshotSha256 win025DeviceInformationRows'}
    for name, fields in maps.items(): out[name] = scalars(value.get(name), fields)
    rows = {'win025Observations': 'id collection_status observed_at received_at reason_code evidence_jsonb_sha256 scope lsa_protection_mode lsa_protection_running wdigest_use_logon_credential',
            'win025Assessments': 'id observation_id assessment_scope assessment_mode result severity reason_code rule_id rule_version source_policy_version evaluated_policy_version evaluated_at'}
    for name, fields in rows.items():
        data = value.get(name, []); need(isinstance(data, list) and len(data) <= 8, 'bounded_metadata_rows_required')
        out[name] = [scalars(row, fields) for row in data]
    return out


def instant(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    need(parsed.tzinfo is not None, 'explicit_timezone_required')
    return parsed.astimezone(timezone.utc)


def acceptance_sql(scan_id=None, sequence=None, report_id=None):
    scan = str(uuid.UUID(scan_id)) if scan_id else '00000000-0000-0000-0000-000000000000'
    need(sequence is None or type(sequence) is int and 0 < sequence <= 2**63-1, 'positive_int64_sequence_required')
    report = str(uuid.UUID(report_id)) if report_id else '00000000-0000-0000-0000-000000000000'
    sql = r"""
with d as(select * from device where organization_id='@@ORG@@'::uuid and id='@@DEVICE@@'::uuid),
b as(select * from scan_batch where organization_id='@@ORG@@'::uuid and device_id='@@DEVICE@@'::uuid and scan_id='@@SCAN@@'::uuid),
o as(select o.* from observation o join b on b.organization_id=o.organization_id and b.id=o.scan_batch_id
 join subject s on s.organization_id=o.organization_id and s.id=o.subject_id
 where o.check_id='WIN-025' and s.type='device' and s.device_id='@@DEVICE@@'::uuid),
a as(select a.* from assessment a join o on a.organization_id=o.organization_id and a.observation_id=o.id where a.check_id='WIN-025'),
r as(select * from report where organization_id='@@ORG@@'::uuid and id='@@REPORT@@'::uuid)
select json_build_object('organizationId','@@ORG@@','deviceId','@@DEVICE@@','databaseObservedAt',now(),
'deviceRows',(select count(*)from d),'crossOrganizationSameDeviceIdRows',(select count(*)from device where id='@@DEVICE@@'::uuid and organization_id<>'@@ORG@@'::uuid),
'device',(select json_build_object('status',d.status,'identityState',d.identity_state,'clockStatus',d.clock_status,
 'agentVersion',left(d.agent_version,50),'configSchemaVersion',d.config_schema_version,'keyProtection',d.key_protection,
 'keyThumbprintSha256',encode(sha256(convert_to(d.key_thumbprint,'UTF8')),'hex'),
 'publicJwkJsonbSha256',encode(sha256(convert_to(d.public_key_jwk::text,'UTF8')),'hex'),
 'installationIdSha256',encode(sha256(convert_to(d.installation_id::text,'UTF8')),'hex'),
 'machineFingerprintHash',left(d.machine_fingerprint_hash,64),'lastSeenAt',d.last_seen_at,'lastFullScanAt',d.last_full_scan_at,
 'lastAcceptedSequence',d.last_accepted_sequence,'projectionSequence',d.projection_sequence,'projectionCompletedAt',d.projection_completed_at,
 'capabilitiesArrayValid',jsonb_typeof(d.supported_check_ids)='array',
 'win025Supported',coalesce(d.supported_check_ids?'WIN-025',false))from d),
'sessionMetadata',json_build_object('unexpiredCount',(select count(*)from agent_session where organization_id='@@ORG@@'::uuid and device_id='@@DEVICE@@'::uuid and expires_at>now()),
 'latestSessionChallengeUsedAt',(select max(used_at)from agent_challenge where device_id='@@DEVICE@@'::uuid and purpose='session')),
'policy',(select json_build_object('version',p.version,'win025Active',p.configuration->'activeCheckIds'?'WIN-025',
 'win025Mode',p.configuration#>>'{checks,WIN-025,assessmentMode}',
 'configurationJsonbSha256',encode(sha256(convert_to(p.configuration::text,'UTF8')),'hex'))from policy_revision p
 where p.organization_id='@@ORG@@'::uuid order by p.version desc limit 1),
'matchingBatchRows',(select count(*)from b),'matchingSequenceRows',(select count(*)from scan_batch where organization_id='@@ORG@@'::uuid and device_id='@@DEVICE@@'::uuid and sequence=@@SEQ@@),
'batch',(select json_build_object('scanId',scan_id,'sequence',sequence,'policyVersion',policy_version,'completedAt',completed_at,
 'receivedAt',received_at,'payloadSha256',left(lower(payload_hash),64),'payloadHashLengthValid',length(payload_hash)=64,
 'isFull',is_full,'clockInconsistent',clock_inconsistent,'replacedProjection',replaced_projection)from b limit 1),
'win025ObservationRows',(select count(*)from o),
'win025Observations',(select coalesce(json_agg(x),'[]')from(select o.id,o.collection_status,o.observed_at,o.received_at,
 left(o.reason_code,96)reason_code,encode(sha256(convert_to(o.evidence::text,'UTF8')),'hex')evidence_jsonb_sha256,
 case when o.evidence->>'scope'='machine' then 'machine' else null end scope,
 case when o.evidence->>'lsaProtectionMode'in('disabled','uefi_lock','without_uefi_lock','not_configured','unknown')then o.evidence->>'lsaProtectionMode' else null end lsa_protection_mode,
 case when jsonb_typeof(o.evidence->'lsaProtectionRunning')='boolean'then o.evidence->'lsaProtectionRunning'else null end lsa_protection_running,
 case when jsonb_typeof(o.evidence->'wdigestUseLogonCredential')='boolean'then o.evidence->'wdigestUseLogonCredential'else null end wdigest_use_logon_credential
 from o order by o.observed_at desc,o.id desc limit 4)x),
'win025AssessmentRows',(select count(*)from a),
'win025Assessments',(select coalesce(json_agg(x),'[]')from(select a.id,a.observation_id,a.assessment_scope,a.assessment_mode,a.result,a.severity,
 left(a.reason_code,96)reason_code,left(a.rule_id,96)rule_id,left(a.rule_version,40)rule_version,a.source_policy_version,a.evaluated_policy_version,a.evaluated_at
 from a order by a.evaluated_at desc,a.id desc limit 8)x),
'deviceProjectionMatchesSelectedBatch',(select d.projection_sequence=b.sequence and d.projection_completed_at=b.completed_at from d cross join b limit 1),
'report',(select json_build_object('id',r.id,'state',r.state,'kind',r.kind,'createdAt',r.created_at,
 'periodStart',r.period_start,'periodEnd',r.period_end,'snapshotVersion',r.snapshot->>'snapshotVersion',
 'snapshotSha256',encode(sha256(convert_to(r.snapshot::text,'UTF8')),'hex'),
 'win025DeviceInformationRows',(select count(*)from jsonb_array_elements(case when jsonb_typeof(r.snapshot->'informationalChecks')='array'then r.snapshot->'informationalChecks'else'[]'::jsonb end)x
 where x->>'checkId'='WIN-025'and x#>>'{subject,type}'='device'and x#>>'{subject,key}'='@@DEVICE@@'))from r limit 1))
"""
    for key, value in {'ORG': ORG, 'DEVICE': DEVICE, 'SCAN': scan, 'SEQ': str(sequence or -1), 'REPORT': report}.items():
        sql = sql.replace('@@' + key + '@@', value)
    need(len(sql.encode()) < 20000 and '@@' not in sql, 'closed_bounded_sql_required')
    return sql


def review(value, *, scan_id=None, sequence=None, since=None, policy_version=2, baseline=None, payload_sha=None, report_id=None):
    need(len(json.dumps(value).encode()) <= 65536, 'minimized_sql_result_bound')
    value = minimized(value)
    for key in ('deviceRows', 'crossOrganizationSameDeviceIdRows', 'matchingBatchRows', 'matchingSequenceRows', 'win025ObservationRows', 'win025AssessmentRows'):
        need(type(value[key]) is int and value[key] >= 0, 'nonnegative_integer_metadata_count_required')
    need(value['organizationId'] == ORG and value['deviceId'] == DEVICE and value['deviceRows'] == 1
         and value['crossOrganizationSameDeviceIdRows'] == 0, 'one_exact_target_device_required')
    device = value['device']
    need(device['status'] == 'active' and device['identityState'] == 'ok', 'active_registered_identity_required')
    for key in ('keyThumbprintSha256', 'publicJwkJsonbSha256', 'installationIdSha256', 'machineFingerprintHash'):
        need(SHA.fullmatch(device[key]) is not None, 'identity_hash_required')
    checks = {'singleRegisteredDevice': True}
    if baseline:
        need(baseline['organizationId'] == ORG and baseline['deviceId'] == DEVICE, 'same_baseline_target_required')
        for key in ('keyThumbprintSha256', 'publicJwkJsonbSha256', 'installationIdSha256', 'machineFingerprintHash', 'keyProtection'):
            need(device[key] == baseline['device'][key], 'device_identity_changed_' + key)
        checks['registeredIdentityPreserved'] = True
    if scan_id:
        batch = value['batch']; cut = instant(since)
        need(value['matchingBatchRows'] == 1 and value['matchingSequenceRows'] == 1 and batch['scanId'] == str(uuid.UUID(scan_id))
             and batch['sequence'] == sequence and batch['policyVersion'] == policy_version, 'one_exact_scan_and_sequence_required')
        need(batch['isFull'] is True and batch['clockInconsistent'] is False and batch['replacedProjection'] is True
             and instant(batch['completedAt']) >= cut and instant(batch['receivedAt']) >= cut, 'fresh_full_projection_batch_required')
        need(batch['payloadHashLengthValid'] is True and SHA.fullmatch(batch['payloadSha256']) is not None, 'valid_payload_sha_required')
        need(device['agentVersion'] == '0.3.13' and device['clockStatus'] == 'ok' and device['lastAcceptedSequence'] >= sequence
             and value['deviceProjectionMatchesSelectedBatch'] is True, 'new_agent_current_projection_required')
        need(value['policy']['version'] == policy_version and value['policy']['win025Active'] is True
             and value['policy']['win025Mode'] == 'informational' and device['capabilitiesArrayValid'] is True and device['win025Supported'] is True,
             'explicit_informational_policy_and_capability_required')
        need(value['win025ObservationRows'] == 1 and len(value['win025Observations']) == 1, 'one_win025_observation_required')
        observation = value['win025Observations'][0]
        need(observation['collection_status'] == 'collected' and observation['scope'] == 'machine', 'native_collected_win025_metadata_required')
        need(SHA.fullmatch(observation['evidence_jsonb_sha256']) is not None, 'collected_evidence_hash_required')
        assessments = value['win025Assessments']
        need(1 <= value['win025AssessmentRows'] <= 8 and bool(assessments), 'bounded_win025_assessment_required')
        current = assessments[0]
        need(current['observation_id'] == observation['id'] and current['assessment_scope'] == 'current'
             and current['assessment_mode'] == 'informational' and current['result'] is None and current['severity'] is None
             and current['source_policy_version'] == policy_version and current['evaluated_policy_version'] == policy_version,
             'informational_current_assessment_required')
        if payload_sha:
            need(SHA.fullmatch(payload_sha) and batch['payloadSha256'] == payload_sha, 'expected_payload_hash_mismatch')
        checks.update(singleStoredBatchAndSequence=True, freshWin025Projection=True, informationalAssessment=True,
                      expectedPayloadHashProvided=bool(payload_sha))
        sessions = value['sessionMetadata'] or {}
        checks['unexpiredAgentSessionObserved'] = type(sessions.get('unexpiredCount')) is int and sessions['unexpiredCount'] > 0
        latest_challenge = sessions.get('latestSessionChallengeUsedAt')
        checks['sessionChallengeRedeemedSinceAcceptanceStart'] = bool(latest_challenge and instant(latest_challenge) >= cut)
        if baseline:
            need(sequence > baseline['device']['lastAcceptedSequence'], 'fresh_sequence_must_exceed_baseline')
    if report_id:
        report = value['report']
        need(report and report['id'] == str(uuid.UUID(report_id)) and report['state'] == 'ready'
             and report['win025DeviceInformationRows'] == 1, 'existing_ready_report_with_exact_device_win025_required')
        checks['existingReportContainsWin025DeviceInformation'] = True
    return {'schemaVersion': 'sikkerheit-optiplex-minimized-server-acceptance-v1', 'valid': True, **value, 'checks': checks,
            'sqlOnlyReadback': True, 'clientAckReceiptVerifiedByThisSql': False, 'duplicateAckResponseVerifiedByThisSql': False,
            'hostImageValidatedByThisSql': False, 'freshEnrollmentQualified': False, 'fullPilotQualified': False, 'reportWasCreatedByThisHelper': False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('baseline', 'scan')); p.add_argument('--work', required=True, type=Path)
    p.add_argument('--scope-sha256', required=True); p.add_argument('--scan-id'); p.add_argument('--sequence', type=int)
    p.add_argument('--since-utc'); p.add_argument('--baseline', type=Path); p.add_argument('--payload-sha256');p.add_argument('--report-id')
    args = p.parse_args(); raw = private_file(args.work / 'capture-scope.json', 65536); scope = json.loads(raw)
    need(hashlib.sha256(raw).hexdigest() == args.scope_sha256 and scope['approved'] is True
         and scope['schemaVersion'] == 'sikkerheit-integration-capture-v1', 'pinned_readonly_scope_required')
    need(os.getuid() == 0 and sys.platform == 'linux' and socket.gethostname() == scope['hostname']
         and args.work.resolve().parent == Path('/srv/sikkerheit-test-artifacts')
         and str(args.work.resolve()) == scope['work'] and SHA.fullmatch(scope['dbContainerId']), 'exact_root_test_target_required')
    if args.mode == 'scan': need(args.scan_id and args.sequence and args.since_utc, 'exact_fresh_scan_inputs_required')
    io = IO(args.work, db=scope['dbContainerId']); value = io.query(acceptance_sql(args.scan_id, args.sequence, args.report_id))
    baseline = json.loads(private_file(args.baseline)) if args.baseline else None
    result = review(value, scan_id=args.scan_id, sequence=args.sequence, since=args.since_utc,
                    baseline=baseline, payload_sha=args.payload_sha256, report_id=args.report_id)
    output = args.work / ('optiplex-acceptance-' + args.mode + '-' + uuid.uuid4().hex[:8] + '.json')
    write_new(output, (json.dumps(result, indent=2) + '\n').encode())
    print(json.dumps({'valid': True, 'file': str(output), 'sha256': hashlib.sha256(output.read_bytes()).hexdigest(),
                      'organizationId': ORG, 'deviceId': DEVICE, 'checks': result['checks'], 'fullPilotQualified': False}))


if __name__ == '__main__':
    main()
