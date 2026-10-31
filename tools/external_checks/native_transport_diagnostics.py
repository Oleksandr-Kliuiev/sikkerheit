"""Closed terminal state must be fsynced before deleting an owned ephemeral native-lab database."""
import datetime
import json
import os
from pathlib import Path
import re
import uuid

from containers import bounded

LABEL = 'sikkerheit.external.transporthost'
CHECKS = {
    'ssh-audit': {'ssh_algorithms'},
    'testssl': {'certificate_chain', 'certificate_hostname', 'certificate_expiry', 'tls_protocols', 'tls_ciphers'},
    'nuclei': {'sikkerheit-directory-index', 'sikkerheit-git-head', 'sikkerheit-docker-catalog'},
}
STATES = {'awaiting_report', 'queued', 'running', 'completed', 'partial', 'failed', 'cancelled'}
REASONS = {None, 'scope_inactive', 'organization_inactive', 'approval_removed', 'execution_budget', 'execution_deadline', 'normalizer_failed', 'cancelled'}
FIELDS = {'runId', 'runState', 'sourceKind', 'executionState', 'reasonCode', 'startedAt', 'deadlineAt', 'finishedAt',
          'normalizations', 'tcpConnections', 'transferBytes', 'reportPresent', 'manifestPresent', 'checks', 'jobState', 'jobAttempts', 'jobErrorClass'}
QUERY = """begin read only;set local statement_timeout='3000ms';
select coalesce(json_agg(row_to_json(x)), '[]') from (
 select e.run_id as "runId",r.state as "runState",r.source_kind as "sourceKind",e.state as "executionState",
 e.reason_code as "reasonCode",e.started_at as "startedAt",e.deadline_at as "deadlineAt",e.finished_at as "finishedAt",
 e.normalizations,e.tcp_connections as "tcpConnections",e.transfer_bytes as "transferBytes",
 r.report is not null as "reportPresent",e.manifest is not null as "manifestPresent",
 (select json_agg(json_build_object('checkId',c->>'checkId','status',c->>'status','reasonCode',c->>'reasonCode'))
  from jsonb_array_elements(coalesce(r.report->'checks','[]'::jsonb)) c) as "checks",
 j.state as "jobState",j.attempts as "jobAttempts",case when j.last_error is null then null
 when j.last_error in ('normalizer_timeout','normalizer_unavailable','normalizer_failed','normalizer_receipt_invalid',
 'managed_evidence_invalid','invalid_worker_reply','execution_deadline','execution_budget','approval_removed','scope_inactive')
 then j.last_error else 'other_error' end as "jobErrorClass"
 from external_execution e join external_run r on (r.organization_id,r.id)=(e.organization_id,e.run_id)
 left join job j on j.organization_id=e.organization_id and j.input_id=e.run_id::text and j.type='external_dns'
 order by e.created_at) x;rollback;"""


def require(value, code):
    if not value: raise ValueError(code)


def _run(args):
    value = bounded(args, timeout=5, maximum=131072)
    require(value['code'] == 0, 'diagnostic_query_failed')
    return value['stdout']


def _atomic(path, value):
    require(not path.exists() and not path.is_symlink(), 'existing_diagnostic_preserved')
    temporary = path.with_name(path.name + '-' + uuid.uuid4().hex + '.new')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write((json.dumps(value, sort_keys=True) + '\n').encode()); stream.flush(); os.fsync(fd)
        os.replace(temporary, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(parent)
        finally: os.close(parent)
    finally:
        os.close(fd); temporary.unlink(missing_ok=True)


def _projection(raw, adapter):
    rows = json.loads(next(line for line in raw.decode().splitlines() if line.startswith('[')))
    require(isinstance(rows, list) and len(rows) <= 20 and adapter in CHECKS, 'closed_diagnostic_rows')
    for row in rows:
        require(isinstance(row, dict) and set(row) == FIELDS and row['runState'] in STATES and row['executionState'] in STATES
            and row['sourceKind'] in (None, 'managed_runner', 'operator_provided') and row['reasonCode'] in REASONS,
            'closed_diagnostic_state')
        require(str(uuid.UUID(row['runId'])) == row['runId'], 'closed_run_identity')
        require(row['jobState'] in (None, 'queued', 'running', 'succeeded', 'failed') and row['jobErrorClass'] in
            (None, 'normalizer_timeout', 'normalizer_unavailable', 'normalizer_failed', 'normalizer_receipt_invalid',
             'managed_evidence_invalid', 'invalid_worker_reply', 'execution_deadline', 'execution_budget', 'approval_removed', 'scope_inactive', 'other_error'),
            'closed_job_state')
        require(all(type(row[name]) is int and row[name] >= 0 for name in ('normalizations', 'tcpConnections', 'transferBytes'))
            and (row['jobAttempts'] is None or type(row['jobAttempts']) is int and 0 <= row['jobAttempts'] <= 100)
            and all(type(row[name]) is bool for name in ('reportPresent', 'manifestPresent')), 'closed_diagnostic_counters')
        for check in row['checks'] or []:
            require(set(check) == {'checkId', 'status', 'reasonCode'} and check['checkId'] in CHECKS[adapter]
                and check['status'] in ('observed', 'unsupported', 'error') and check['reasonCode'] in (None, 'unsupported', 'tool_error'),
                'raw_or_unexpected_worker_fields_rejected')
        dates = []
        for name in ('startedAt', 'deadlineAt', 'finishedAt'):
            value = row[name]
            require(value is None or isinstance(value, str) and len(value) <= 40, 'closed_diagnostic_timestamp')
            dates.append(None if value is None else datetime.datetime.fromisoformat(value))
        started, deadline, finished = dates
        predicates = {'runCompleted': row['runState'] == 'completed', 'managedSource': row['sourceKind'] == 'managed_runner',
            'executionCompleted': row['executionState'] == 'completed', 'timestampsPresent': all(dates),
            'finishWithinDeadline': bool(finished and deadline and finished <= deadline),
            'deadlineNinetySeconds': bool(started and deadline and abs((deadline-started).total_seconds()-90) < .002),
            'normalizationsOne': row['normalizations'] == 1, 'tcpPositive': row['tcpConnections'] > 0,
            'bytesPositive': row['transferBytes'] > 0}
        row['completedLoadPredicates'] = predicates
        row['failedPredicateNames'] = [name for name, passed in predicates.items() if not passed]
    return rows


def capture_before_delete(state, container, adapter, delete):
    """No raw facts/messages/configs. Diagnostic failure cannot hide failure or skip verified-owned cleanup."""
    state = Path(state); owned = False
    summary = {'status': 'invalid', 'ownedContainerVerified': False, 'persistedBeforePgDelete': False}
    try:
        record = json.loads((state / 'container.json').read_text())
        require(re.fullmatch('[a-f0-9]{64}', container) and record['id'] == container, 'recorded_pg_required')
        owner = _run(['docker', 'inspect', '--format', '{{index .Config.Labels "' + LABEL + '"}}', container]).decode().strip()
        require(owner == record['owner'], 'owned_pg_label_required'); owned = True
        raw = _run(['docker', 'exec', '--env', 'PGPASSFILE=/run/secrets/pgpass', container, 'psql', '--no-psqlrc', '-At',
                    '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'sikkerheit_native', '-c', QUERY])
        summary = {'status': 'captured', 'ownedContainerVerified': True, 'rows': _projection(raw, adapter),
                   'persistedBeforePgDelete': True, 'rawFactsLogsTokensExcluded': True}
    except Exception as error:
        summary = {'status': 'invalid', 'ownedContainerVerified': owned, 'persistedBeforePgDelete': True,
                   'closedErrorType': type(error).__name__ if type(error).__name__ in
                   ('ValueError', 'JSONDecodeError', 'ExecutionFailure', 'FileNotFoundError', 'StopIteration') else 'OtherError'}
    try: _atomic(state / 'terminal-diagnostic.json', summary)
    except Exception:
        summary = {'status': 'invalid', 'ownedContainerVerified': owned, 'persistedBeforePgDelete': False,
                   'closedErrorType': 'DiagnosticPersistenceFailure'}
    summary = {**summary, 'pgRemoved': False}
    if owned:
        try: delete(); summary['pgRemoved'] = True
        except Exception:
            summary['status'] = 'invalid'; summary['closedCleanupError'] = 'OwnedPgRemovalFailure'
    return summary
