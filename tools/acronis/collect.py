"""Export Acronis task metadata to organization assurance. Offline plan by default.

--fetch requires an enabled, qualified private mapping and existing credentials.
The only POST is OAuth token issuance; all workload operations are GET.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

# Explicit paths also support python -I. These directories contain repository code only.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'assurance'))
from backup_import import normalize
from client import Client, RESOURCES, TASKS, task_pages
from settings import ReadFailure, SCOPES, private_json, private_parent, save_new, timestamp, utc, validate_config


def tenant_matches(value, config):
    if isinstance(value, dict):
        entries = [value[k] for k in ('uuid', 'id') if value.get(k) not in (None, '')]
    else:
        entries = [value]
    allowed = {config['acronisTenantId'], config['acronisLegacyTenantId']} - {None}
    if not entries or any(not isinstance(v, str) or v.lower() not in allowed for v in entries):
        raise ReadFailure('tenant_scope_mismatch')


def validate_task(task, workload, config, now, expected_type=None):
    if not isinstance(task, dict) or type(task.get('id')) is not int or task['id'] <= 0:
        raise ReadFailure('invalid_task_identity')
    tenant_matches(task.get('tenant'), config)
    resource = task.get('resource')
    if not isinstance(resource, dict) or not isinstance(resource.get('id'), str) \
            or resource['id'].casefold() != workload['resourceId'].casefold():
        raise ReadFailure('resource_scope_mismatch')
    allowed_types = [expected_type] if expected_type else workload['backupTaskTypes']
    if task.get('type') not in allowed_types:
        raise ReadFailure('unqualified_task_type')
    state = task.get('state')
    if state not in ('enqueued', 'assigned', 'started', 'paused', 'completed'):
        raise ReadFailure('unsupported_task_state')
    times = {}
    for key in ('enqueuedAt', 'startedAt', 'completedAt', 'updatedAt'):
        if task.get(key) not in (None, ''):
            at = timestamp(task[key])
            if at > now:
                raise ReadFailure('future_task_time')
            times[key] = at
    started = times.get('startedAt', times.get('enqueuedAt'))
    if started is None or ('completedAt' in times and times['completedAt'] < started):
        raise ReadFailure('missing_or_inconsistent_task_time')
    status = 'unknown'
    if state == 'completed':
        if 'completedAt' not in times:
            raise ReadFailure('missing_task_completion')
        result = task.get('result')
        code = result.get('code') if isinstance(result, dict) else None
        # Warnings and cancellations cannot support a successful backup or restore claim.
        status = 'success' if code == 'ok' else 'failed' if code in ('error', 'warning', 'cancelled', 'abandoned', 'timedout') else 'unknown'
        if code == 'ok' and 'warnings' in result:
            status = ('failed' if result['warnings'] else 'success') if isinstance(result['warnings'], list) else 'unknown'
    elif state in ('enqueued', 'assigned', 'started', 'paused'):
        status = 'running'
    return started, times.get('completedAt'), status


def collect(config, client, now=None):
    rows = []
    for workload in config['workloads']:
        resource = client.get(RESOURCES + workload['resourceId'], {'include_attributes': 'false'})
        if not isinstance(resource, dict) or resource.get('id', '').casefold() != workload['resourceId'].casefold():
            raise ReadFailure('resource_identity_mismatch')
        tenant_matches(resource.get('tenant_id'), config)
        tasks = task_pages(client, workload)
        proofs = [(proof, client.get(TASKS + '/' + proof['taskId'])) for proof in workload['restoreTests']]
        observed = now or datetime.now(timezone.utc)
        attempts, successes, restores = [], [], []
        for task in tasks:
            started, completed, status = validate_task(task, workload, config, observed)
            attempts.append((completed or started, status))
            if status == 'success':
                successes.append(completed)
        for proof, task in proofs:
            started, completed, status = validate_task(task, workload, config, observed, proof['taskType'])
            if str(task['id']) != proof['taskId']:
                raise ReadFailure('restore_task_identity_mismatch')
            verified = timestamp(proof['verifiedAt'])
            if verified > observed or completed is None or verified < completed or status not in ('success', 'failed'):
                raise ReadFailure('restore_proof_not_completed_or_verified')
            # The owner attests that the recovered data was checked for this exact task.
            result = 'success' if status == 'success' and proof['verificationResult'] == 'success' else 'failed'
            restores.append((completed, result))
        latest_at = max((at for at, _ in attempts), default=None)
        latest_statuses = {status for at, status in attempts if at == latest_at}
        latest_status = next(iter(latest_statuses)) if len(latest_statuses) == 1 else 'unknown'
        restore_at = max((at for at, _ in restores), default=None)
        restore_statuses = {status for at, status in restores if at == restore_at}
        restore_status = next(iter(restore_statuses)) if len(restore_statuses) == 1 else 'unknown'
        rows.append({'id': workload['id'], 'lastSuccessAt': utc(max(successes)) if successes else None,
            'lastAttemptAt': utc(latest_at) if latest_at else None, 'lastAttemptStatus': latest_status,
            'retentionDays': None, 'immutable': None,
            'lastRestoreTestAt': utc(restore_at) if restore_at else None, 'lastRestoreTestResult': restore_status})
    observed = now or datetime.now(timezone.utc)
    exported = {'schemaVersion': 'backup-evidence-v1', 'organizationId': config['organizationId'],
        'provider': 'acronis-atera', 'observedAt': utc(observed), 'complete': True, 'workloads': rows}
    snapshot = normalize(exported, config['organizationId'], observed)
    return snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--credentials', type=Path)
    parser.add_argument('--output', type=Path, help='New private AssuranceSnapshot; never replaces a live source.')
    args = parser.parse_args()
    client = None
    try:
        config = validate_config(private_json(args.config))
        if not args.fetch:
            if args.credentials or args.output:
                raise ReadFailure('credentials_and_output_require_fetch')
            print(json.dumps({'mode': 'offline_plan', 'enabled': config['enabled'], 'workloads': len(config['workloads']),
                'readOnlyAccessConfirmed': config['readOnlyAccessConfirmed'], 'mappingConfirmed': config['mappingConfirmed'],
                'scopes': list(SCOPES),
                'dataMethods': ['GET'], 'authentication': 'POST /api/2/idp/token', 'subscriptionActivated': False,
                'retentionAndImmutability': 'unknown', 'restoreProof': 'exact_task_and_owner_verification_required'}))
            return 0
        if not config['enabled'] or not config['readOnlyAccessConfirmed'] or not config['mappingConfirmed']:
            raise ReadFailure('disabled_or_access_mapping_not_qualified')
        if args.credentials is None or args.output is None:
            raise ReadFailure('credentials_and_output_required')
        destination = private_parent(args.output)
        client = Client(config, private_json(args.credentials))
        client.authenticate()
        snapshot = collect(config, client)
        # No vendor context, names, mailboxes, error payloads or tokens are persisted.
        content = json.dumps(snapshot)
        if client.secret in content or client.token in content:
            raise ReadFailure('secret_reflection')
        save_new(destination, snapshot)
        print(json.dumps({'mode': 'draft_saved', 'readOnly': True, 'workloads': len(snapshot['backup']['workloads']),
            'complete': snapshot['backup']['complete'], 'requests': client.requests,
            'retentionAndImmutability': 'unknown', 'publishedToService': False}))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        code = str(error) if isinstance(error, ReadFailure) else 'transport_or_validation'
        print(json.dumps({'failed': True, 'errorCode': code, 'complete': False, 'automaticRetryAllowed': False}))
        return 1
    finally:
        if client is not None:
            client.clear()


if __name__ == '__main__':
    raise SystemExit(main())
