"""Read-only IAM simulation of the new pilot users, permissions boundaries and expiry."""
from datetime import datetime, timedelta, timezone
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pilot_aws import aws, policy
from pilot_common import ACCOUNT, AWS_BUCKET, WORK, is_permanent, plan, private_write, timestamp

POLICIES = {}


def simulate(kind, at, resources, actions):
    if kind not in POLICIES:
        name = 'SikkerheitCompanyPilot-' + kind + '-20261022'
        identity = aws('iam', 'get-user', '--user-name', name)['User']
        inline = aws('iam', 'get-user-policy', '--user-name', name, '--policy-name', 'PilotScope')['PolicyDocument']
        boundary_arn = identity['PermissionsBoundary']['PermissionsBoundaryArn']
        metadata = aws('iam', 'get-policy', '--policy-arn', boundary_arn)['Policy']
        boundary = aws('iam', 'get-policy-version', '--policy-arn', boundary_arn,
                       '--version-id', metadata['DefaultVersionId'])['PolicyVersion']['Document']
        if inline != policy(kind) or boundary != inline:
            raise ValueError('actual_policy_or_boundary_changed')
        POLICIES[kind] = inline, boundary
    context = [{'ContextKeyName': 'aws:CurrentTime', 'ContextKeyValues': [at.isoformat()], 'ContextKeyType': 'date'}]
    # This managed Free account's principal simulator reports Organizations=false
    # even for successful real S3 reads. Simulate the fresh, verified policy and
    # permissions boundary explicitly; real append/replay are verified separately.
    response = aws('iam', 'simulate-custom-policy', '--policy-input-list', json.dumps(POLICIES[kind][0]),
                   '--permissions-boundary-policy-input-list', json.dumps(POLICIES[kind][1]),
                   '--action-names', *actions, '--resource-arns', *resources, '--context-entries', json.dumps(context))
    return response['EvaluationResults']


def verify(output=None):
    settings = plan()
    now = datetime.now(timezone.utc)
    results = {}
    for kind in ('writer', 'recovery'):
        resource = 'arn:aws:s3:::' + AWS_BUCKET + '/qualification-permission-probe.json'
        actions = ['s3:GetObjectVersion', 's3:PutObject', 's3:DeleteObject', 's3:DeleteObjectVersion']
        current = simulate(kind, now, [resource], actions)
        expected = {'s3:GetObjectVersion': 'allowed', 's3:PutObject': 'allowed' if kind == 'writer' else 'explicitDeny',
                    's3:DeleteObject': 'explicitDeny', 's3:DeleteObjectVersion': 'explicitDeny'}
        if len(current) != 4 or any(e['EvalDecision'] != expected[e['EvalActionName']] for e in current):
            raise ValueError('current_policy_mismatch')
        if is_permanent(settings):
            # No date may change a decision: the same simulation ten years from now must give the same answers.
            later = simulate(kind, now + timedelta(days=3650), [resource], actions)
            if len(later) != 4 or any(e['EvalDecision'] != expected[e['EvalActionName']] for e in later):
                raise ValueError('time_limited_policy_found')
        else:
            deadline = timestamp(settings['endsAt'] if kind == 'writer' else settings['recoveryUntil'])
            expired = simulate(kind, deadline + timedelta(seconds=1), [resource], actions)
            if len(expired) != 4 or any(e['EvalDecision'] != 'explicitDeny' for e in expired):
                raise ValueError('expiry_policy_mismatch')
        outside = simulate(kind, now, ['arn:aws:s3:::sikkerheit-test-journal-20261018-926804199556/example.json'], actions)
        if len(outside) != 4 or any(e['EvalDecision'] != 'explicitDeny' for e in outside):
            raise ValueError('outside_scope_not_denied')
        results[kind] = {'currentScopePassed': True, 'outsideBucketDenied': True,
                         'allActionsDeniedAfterCutoff': not is_permanent(settings),
                         'cutoff': None if is_permanent(settings) else deadline.isoformat(),
                         'deleteVersionDenied': True, 'readOnly': kind == 'recovery'}
    private_write(output or WORK / 'aws/permission-simulation.json', {'readOnlySimulation': True,
                  'kind': 'fresh_identity_policy_and_permissions_boundary',
                  'principalOrganizationsSimulationUsable': False, 'results': results})
    return results


if __name__ == '__main__':
    try:
        print(json.dumps(verify()))
    except Exception as error:
        print(json.dumps({'stopped': True, 'errorType': type(error).__name__,
                          'safeCode': str(error) if isinstance(error, ValueError) else 'read_failed'}))
        raise SystemExit(1)
