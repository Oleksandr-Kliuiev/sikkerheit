"""Owner decision 2026-11-08: this VPS is the permanent production platform, so the storage setup loses every end date.

Modes (each is separate; nothing here runs without an explicit command):
  prepare               local only: write the permanent plan beside the extension plan
  aws                   owner AWS login: writer/recovery keep their scope and lose the date condition
  record-server-hashes  read-only on the VPS: pin the files that vps may replace
  vps-dry-run           local only: run the exact remote program against a synthetic server tree
  vps                   on the VPS under the maintenance lock: tools, plan, new B2 keys; removes the two end timers
  vps-rollback          on the VPS, before 2026-12-31 07:30 UTC only: restore the saved copies and the end timers
The app, database and Caddy are never restarted here. The B2 Master step runs separately (pilot_b2.py --permanent).
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pilot_common as common
import pilot_permanent_remote as remote

OWNER_DECISION = '2026-11-08'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']
SOURCES = ('tools/vps/backup.py', 'tools/vps/pilot_b2.py', 'tools/vps/pilot_common.py', 'tools/vps/pilot_guard.py',
           'tools/vps/pilot_watch.py')
# What the server should be running today: the 2026-11-01 extension for three files, the 2026-10-22/23 release for two.
DEPLOYED_SOURCE_SHA256 = {
    'tools/vps/backup.py': '0c7aa8dfbd88fb8a7dc36d0f43d2dfa46b7304320f451e34c6f7f7ed217606ef',
    'tools/vps/pilot_b2.py': 'ba41aceaa343c83a517f449a3434d2264d875aa3640b8f38c46b75c4c2b1c35f',
    'tools/vps/pilot_common.py': '954d4b0cf98937e4a8d12250224b32719ee082679293a4773a156d79400b22e1',
    'tools/vps/pilot_guard.py': 'b31ad255a0da466e50b9d9f59bed2c3973f7baa9e3c1613577a327e86cf7c896',
    'tools/vps/pilot_watch.py': '3d633c9e33f3ac05834e7f1148e0b30f3646e82fd83c3a01ff63def5df22f85f',
}
# The end timers fire at 08:30:00 and 08:37:31 UTC; restoring them later would make a Persistent timer fire at once.
ROLLBACK_DEADLINE = '2026-12-31T07:30:00+00:00'


def folder():
    return common.WORK / 'permanent'


def use_work(path):
    """Synthetic work directory for the dry run and tests; the real one stays untouched."""
    common.WORK, common.EXTENSION, common.PERMANENT = (path, path / 'extension/pilot-plan.json',
                                                       path / 'permanent/pilot-plan.json')


def require_permanent():
    settings = common.plan()
    if not common.is_permanent(settings):
        raise ValueError('prepare_first')
    return settings


def prepare():
    if common.PERMANENT.exists():
        raise ValueError('permanent_plan_exists')
    current = common.plan()
    if 'endsAt' not in current or 'recoveryUntil' not in current:
        raise ValueError('window_plan_required')
    value = {key: item for key, item in current.items() if key not in ('endsAt', 'recoveryUntil', 'extension')}
    value.update(format=common.PERMANENT_FORMAT, permanent=True, maxPayloadBytes=common.PERMANENT_MAX_PAYLOAD_BYTES,
                 maxActiveRepositoryBytes=common.PERMANENT_MAX_REPOSITORY_BYTES,
                 approval={'approvedBy': 'owner', 'approvedOn': OWNER_DECISION, 'previousEndsAt': current['endsAt'],
                           'previousRecoveryUntil': current['recoveryUntil']})
    common.private_write(common.PERMANENT, value)
    effective = common.plan()
    return {'permanentPlan': str(common.PERMANENT), 'permanent': common.is_permanent(effective), 'endsAt': effective.get('endsAt'),
            'maxPayloadBytes': effective['maxPayloadBytes'], 'maxActiveRepositoryBytes': effective['maxActiveRepositoryBytes']}


def aws_policies():
    import aws_temporary_access as owner
    from pilot_aws import aws, policy, free_plan, document
    from pilot_permissions import verify
    require_permanent()
    receipt = folder() / 'aws-result.json'
    if receipt.exists():
        raise ValueError('aws_policies_already_updated')
    owner.check_owner()
    state = free_plan()  # Identity only: FREE or PAID are both fine on a permanent plan.
    result = {'accountPlanType': state.get('accountPlanType'), 'accountPlanStatus': state.get('accountPlanStatus'),
              'accountPlanExpirationDate': state.get('accountPlanExpirationDate')}
    for kind in ('writer', 'recovery'):
        name = 'SikkerheitCompanyPilot-' + kind + '-20261022'
        arn = f'arn:aws:iam::{common.ACCOUNT}:policy/{name}-boundary'
        desired = policy(kind)
        if 'aws:CurrentTime' in json.dumps(desired):
            raise ValueError('policy_still_dated')
        ref = document('../permanent/aws-' + kind + '-policy.json', desired)
        meta = aws('iam', 'get-policy', '--policy-arn', arn)['Policy']
        current = aws('iam', 'get-policy-version', '--policy-arn', arn, '--version-id', meta['DefaultVersionId'])['PolicyVersion']['Document']
        previous_default = meta['DefaultVersionId']
        if current != desired:
            versions = aws('iam', 'list-policy-versions', '--policy-arn', arn)['Versions']
            if len(versions) >= 5:
                oldest = min((v for v in versions if not v['IsDefaultVersion']), key=lambda v: v['CreateDate'])
                aws('iam', 'delete-policy-version', '--policy-arn', arn, '--version-id', oldest['VersionId'])
            aws('iam', 'create-policy-version', '--policy-arn', arn, '--policy-document', ref, '--set-as-default')
        aws('iam', 'put-user-policy', '--user-name', name, '--policy-name', 'PilotScope', '--policy-document', ref)
        boundary = aws('iam', 'get-policy', '--policy-arn', arn)['Policy']
        if (aws('iam', 'get-policy-version', '--policy-arn', arn, '--version-id', boundary['DefaultVersionId'])['PolicyVersion']['Document'] != desired
                or aws('iam', 'get-user-policy', '--user-name', name, '--policy-name', 'PilotScope')['PolicyDocument'] != desired
                or aws('iam', 'list-user-policies', '--user-name', name)['PolicyNames'] != ['PilotScope']
                or aws('iam', 'list-attached-user-policies', '--user-name', name)['AttachedPolicies']):
            raise ValueError('aws_policy_readback_mismatch')
        result[kind] = {'user': name, 'boundaryVersion': boundary['DefaultVersionId'], 'previousBoundaryVersion': previous_default}
    result['simulation'] = verify(folder() / 'aws-permission-simulation.json')
    common.private_write(receipt, result)
    return result


def remote_call(mode, payload, timeout, phase):
    source = (Path(__file__).resolve().parent / 'pilot_permanent_remote.py').read_text()
    result = subprocess.run([*SSH, 'python3 -I -c ' + shlex.quote(source) + ' ' + mode], input=json.dumps(payload).encode(),
                            capture_output=True, timeout=timeout, check=False)
    if result.returncode:
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        common.private_write(folder() / (phase + '-private-error-' + stamp + '.json'),
                             {'exitCode': result.returncode, 'stderr': result.stderr.decode(errors='replace')[-4096:]})
        raise ValueError('remote_' + phase + '_stopped_inspect_private_result')
    return json.loads(result.stdout)


def record_server_hashes():
    require_permanent()
    target = folder() / 'server-before-hashes.json'
    if target.exists():
        raise ValueError('server_hashes_already_recorded')
    hashes = remote_call('hashes', {'sources': list(SOURCES)}, 90, 'record-server-hashes')
    credentials = '/srv/sikkerheit-test/backup-credentials/'
    known = {'/opt/sikkerheit/' + rel: value for rel, value in DEPLOYED_SOURCE_SHA256.items()}
    known.update({credentials + 'pilot-plan.json': hashlib.sha256(common.EXTENSION.read_bytes()).hexdigest(),
                  credentials + 'b2-writer.json': hashlib.sha256((common.WORK / 'b2-extension/writer.json').read_bytes()).hexdigest(),
                  credentials + 'b2-monitor.json': hashlib.sha256((common.WORK / 'b2-extension/monitor.json').read_bytes()).hexdigest()})
    differences = sorted(path for path, value in known.items() if hashes.get(path) != value)
    missing = sorted(path for path, value in hashes.items() if value is None)
    record = {'recordedAt': datetime.now(timezone.utc).isoformat(), 'hashes': hashes,
              'differencesFromExpected': differences, 'missing': missing}
    if differences or missing:
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        common.private_write(folder() / ('server-hash-differences-' + stamp + '.json'), record)
        raise ValueError('server_differs_from_expected_inspect_private_record')
    common.private_write(target, record)
    return {'recorded': len(hashes), 'matchesExpected': True, 'file': str(target)}


def b64(path):
    return base64.b64encode(Path(path).read_bytes()).decode()


def build_payload():
    """Everything the remote program needs. The recovery key is deliberately not part of it."""
    settings = require_permanent()
    keys = common.WORK / 'b2-permanent'
    for kind in ('writer', 'monitor', 'recovery'):
        if not (keys / (kind + '.verified.json')).exists():
            raise ValueError('new_b2_keys_missing_' + kind)
    if not (folder() / 'aws-result.json').exists():
        raise ValueError('aws_policies_not_updated')
    return {'previousEndsAt': settings['approval']['previousEndsAt'],
            'plan': b64(common.PERMANENT), 'writer': b64(keys / 'writer.json'), 'monitor': b64(keys / 'monitor.json'),
            'sources': {rel: b64(common.ROOT / rel) for rel in SOURCES}}


class SandboxSystem:
    """Local stand-in for systemd, the guard and the writer probe; records what the real run would do."""

    def __init__(self, paths):
        self.paths, self.calls = paths, []

    def systemctl(self, *args, check=True):
        self.calls.append(['systemctl', *args])
        return ''

    def is_active(self, unit):
        return 'active' if unit in remote.KEPT_TIMERS or (self.paths.systemd / unit).exists() else 'inactive'

    def load_state(self, unit):
        return 'loaded' if (self.paths.systemd / unit).exists() else 'not-found'

    def guard(self, paths):
        self.calls.append(['guard'])
        return {'backupAllowed': True, 'permanent': True, 'simulated': True, 'warnings': []}

    def writer_probe(self, paths):
        self.calls.append(['writer-probe'])


def sandbox(base, payload):
    """A synthetic server tree: the window plan and old keys today's server has, and the end units to remove."""
    paths = remote.Paths(base / 'srv/sikkerheit-test', base / 'srv/sikkerheit-test-artifacts', base / 'opt/sikkerheit', base / 'etc/systemd/system')
    paths.credentials.mkdir(parents=True)
    paths.artifacts.mkdir(parents=True)
    plan = json.dumps({'format': 'sikkerheit-company-storage-v1', 'endsAt': payload['previousEndsAt']})
    (paths.credentials / 'pilot-plan.json').write_text(plan)
    for name in ('b2-writer.json', 'b2-monitor.json'):
        (paths.credentials / name).write_text(json.dumps({'keyId': 'old-synthetic', 'expiresAt': payload['previousEndsAt']}))
    for rel in payload['sources']:
        target = paths.source / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('# previous synthetic copy of ' + rel + '\n')
    for path in remote.unit_files(paths):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('[Unit]\nDescription=synthetic ' + path.name + '\n')
    return paths, SandboxSystem(paths)


def vps_dry_run():
    payload = build_payload()
    with tempfile.TemporaryDirectory(prefix='sikkerheit-permanent-dry-run-') as base:
        # resolve(): on macOS the temporary directory sits behind the /var symlink, which the safe writes refuse.
        paths, system = sandbox(Path(base).resolve(), payload)
        rehearsal = {**payload, 'expectedHashes': remote.current_hashes(paths, sorted(payload['sources']))}
        result = remote.apply(rehearsal, paths, system)
        applied = [' '.join(call) for call in system.calls]
        try:
            remote.apply(rehearsal, paths, system)
            raise ValueError('dry_run_second_apply_was_not_refused')
        except ValueError as error:
            if str(error) != 'already_applied_or_partial':
                raise
        for rel in payload['sources']:
            if (paths.source / rel).read_bytes() != base64.b64decode(payload['sources'][rel]):
                raise ValueError('dry_run_source_not_replaced')
        system.calls.clear()
        remote.rollback({'rollbackDeadlineEpoch': float('inf')}, paths, system)
        if json.loads((paths.credentials / 'pilot-plan.json').read_text()).get('endsAt') != payload['previousEndsAt']:
            raise ValueError('dry_run_rollback_did_not_restore_plan')
        recorded = folder() / 'server-before-hashes.json'
    return {'dryRun': True, 'localOnly': True, 'sshUsed': False, 'replacedSources': sorted(payload['sources']),
            'keysFromB2Permanent': ['writer', 'monitor'], 'recoveryKeySent': False, 'planPermanent': result['permanent'],
            'endTimersRemoved': result['endTimersRemoved'], 'sandboxActions': applied, 'secondApplyRefused': True,
            'rollbackRehearsed': True, 'serverHashesRecorded': recorded.exists()}


def vps():
    target = folder() / 'vps-result.json'
    if target.exists():
        raise ValueError('already_applied')
    payload = build_payload()
    record = folder() / 'server-before-hashes.json'
    if not record.exists():
        raise ValueError('record_server_hashes_first')
    payload['expectedHashes'] = common.private_json(record)['hashes']
    result = remote_call('apply', payload, 1800, 'vps')
    common.private_write(target, result)
    return result


def vps_rollback():
    target = folder() / 'vps-rollback-result.json'
    if target.exists() or not (folder() / 'vps-result.json').exists():
        raise ValueError('nothing_to_roll_back')
    deadline = common.timestamp(ROLLBACK_DEADLINE).timestamp()
    result = remote_call('rollback', {'rollbackDeadlineEpoch': deadline}, 900, 'vps-rollback')
    common.private_write(target, result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('mode', choices=['prepare', 'aws', 'record-server-hashes', 'vps-dry-run', 'vps', 'vps-rollback'])
    parser.add_argument('--work', type=Path, help='synthetic work directory; only prepare and vps-dry-run accept it')
    args = parser.parse_args()
    try:
        if args.work:
            if args.mode not in ('prepare', 'vps-dry-run'):
                raise ValueError('work_override_is_local_only')
            use_work(args.work.absolute())
        print(json.dumps({'prepare': prepare, 'aws': aws_policies, 'record-server-hashes': record_server_hashes,
                          'vps-dry-run': vps_dry_run, 'vps': vps, 'vps-rollback': vps_rollback}[args.mode]()))
    except Exception as error:
        safe = str(error) if isinstance(error, ValueError) else type(error).__name__
        print(json.dumps({'stopped': True, 'safeCode': safe}), file=sys.stderr)
        raise SystemExit(1)
