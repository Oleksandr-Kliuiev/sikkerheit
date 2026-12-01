"""Fixed-bucket, expiring IAM roles; no access keys, bucket changes or deployments.

Owner login is isolated in .dev/aws-20261019; never print subprocess errors or credentials.
Default is an offline plan. --apply creates two roles once; --cleanup removes only
roles recorded by this invocation. A partial run must be inspected, not retried.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ROOT / '.dev/aws-20261019'
CLI = PRIVATE / 'awscli-expanded/aws-cli.pkg/Payload/aws-cli/aws'
ACCOUNT = '926804199556'
BUCKET = 'sikkerheit-test-journal-20261018-926804199556'
OWNER = f'arn:aws:iam::{ACCOUNT}:role/managed/AccountFullAccessRole'
PROFILE = 'sikkerheit-owner-setup'


class SafeFailure(Exception):
    pass


def environment():
    env = {k: v for k, v in os.environ.items() if not k.startswith('AWS_')}
    env.update(AWS_CONFIG_FILE=str(PRIVATE / 'config'),
               AWS_SHARED_CREDENTIALS_FILE=str(PRIVATE / 'credentials'),
               AWS_LOGIN_CACHE_DIRECTORY=str(PRIVATE / 'login-cache'),
               AWS_EC2_METADATA_DISABLED='true', AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',
               AWS_MAX_ATTEMPTS='1', AWS_PAGER='', AWS_CLI_AUTO_PROMPT='off')
    return env


def aws(service, operation, *args, missing_ok=False):
    endpoint = 'https://iam.amazonaws.com' if service == 'iam' else 'https://sts.eu-north-1.amazonaws.com'
    region = 'us-east-1' if service == 'iam' else 'eu-north-1'
    result = subprocess.run([str(CLI), service, operation, *args, '--profile', PROFILE,
                             '--region', region, '--endpoint-url', endpoint,
                             '--output', 'json', '--no-cli-pager'],
                            env=environment(), capture_output=True, timeout=60, check=False)
    if result.returncode:
        if missing_ok and b'(NoSuchEntity)' in result.stderr:
            return None
        code = re.search(rb'\(([A-Za-z0-9_.-]{1,80})\)', result.stderr)
        raise SafeFailure(f'{service}.{operation}_' + (code.group(1).decode() if code else 'failed'))
    return json.loads(result.stdout) if result.stdout.strip() else {}


def private_write(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def check_owner():
    identity = aws('sts', 'get-caller-identity')
    if identity.get('Account') != ACCOUNT or not identity.get('Arn', '').startswith(
            f'arn:aws:sts::{ACCOUNT}:assumed-role/AccountFullAccessRole/'):
        raise SafeFailure('unexpected_owner_identity')


def policies(deadline):
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'AWS': OWNER}, 'Action': 'sts:AssumeRole',
        'Condition': {'DateLessThan': {'aws:CurrentTime': deadline}}}]}
    result = {}
    for kind, template in [('writer', 'runtime-policy.json'), ('recovery', 'restore-policy.json')]:
        policy = json.loads((ROOT / 'infra/vps/s3' / template).read_text().replace('BUCKET_NAME', BUCKET))
        for statement in policy['Statement']:
            if statement['Effect'] == 'Allow':
                statement['Condition'] = {'DateLessThan': {'aws:CurrentTime': deadline}}
        result[kind] = policy
    return trust, result


def apply(output):
    # mkdir is exclusive: partial network mutations are never retried accidentally.
    output.mkdir(mode=0o700)
    check_owner()
    deadline = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec='seconds')
    trust, scoped = policies(deadline)
    nonce = uuid.uuid4().hex[:10]
    roles = {kind: f'SikkerheitJournalTest-{kind}-{nonce}' for kind in scoped}
    private_write(output / 'plan.json', {'account': ACCOUNT, 'bucket': BUCKET, 'deadline': deadline,
                                         'roles': roles, 'trust': trust, 'policies': scoped})
    for kind, name in roles.items():
        if aws('iam', 'get-role', '--role-name', name, missing_ok=True) is not None:
            raise SafeFailure('role_collision')
    return resume(output)


def resume(output):
    check_owner()
    plan = json.loads((output / 'plan.json').read_text())
    deadline, roles = plan['deadline'], plan['roles']
    trust, scoped = policies(deadline)
    if plan['account'] != ACCOUNT or plan['bucket'] != BUCKET or plan['trust'] != trust or plan['policies'] != scoped \
            or datetime.fromisoformat(deadline) < datetime.now(timezone.utc) + timedelta(minutes=10):
        raise SafeFailure('invalid_or_expiring_plan')
    for kind, name in roles.items():
        if not re.fullmatch(r'SikkerheitJournalTest-' + kind + r'-[0-9a-f]{10}', name):
            raise SafeFailure('unexpected_role_name')
        if not (output / f'{kind}-created.json').exists():
            if (output / f'{kind}-create-attempt.json').exists():
                raise SafeFailure('ambiguous_create_inspect_before_resume')
            if aws('iam', 'get-role', '--role-name', name, missing_ok=True) is not None:
                raise SafeFailure('role_collision')
            private_write(output / f'{kind}-create-attempt.json', {'role': name})
            aws('iam', 'create-role', '--role-name', name, '--max-session-duration', '3600',
                '--assume-role-policy-document', json.dumps(trust))
            private_write(output / f'{kind}-created.json', {'role': name})
            aws('iam', 'put-role-policy', '--role-name', name, '--policy-name', 'BucketOnlyUntilDeadline',
                '--policy-document', json.dumps(scoped[kind]))
        actual = aws('iam', 'get-role', '--role-name', name)['Role']
        policy = aws('iam', 'get-role-policy', '--role-name', name,
                     '--policy-name', 'BucketOnlyUntilDeadline')['PolicyDocument']
        attached = aws('iam', 'list-attached-role-policies', '--role-name', name)['AttachedPolicies']
        inline = aws('iam', 'list-role-policies', '--role-name', name)['PolicyNames']
        if actual['AssumeRolePolicyDocument'] != trust or actual['MaxSessionDuration'] != 3600 \
                or policy != scoped[kind] or attached or inline != ['BucketOnlyUntilDeadline']:
            raise SafeFailure('role_readback_mismatch')
    for kind, name in roles.items():
        if (output / f'{kind}-session.json').exists():
            continue
        # Session policy is a second restriction; no owner credentials are exported.
        response = aws('sts', 'assume-role', '--role-arn', f'arn:aws:iam::{ACCOUNT}:role/{name}',
                       '--role-session-name', 'sikkerheit-journal-test', '--duration-seconds', '3600',
                       '--policy', json.dumps(scoped[kind]))
        credential = response['Credentials']
        if not credential['AccessKeyId'].startswith('ASIA') or not credential['SessionToken']:
            raise SafeFailure('not_temporary_credentials')
        private_write(output / f'{kind}-session.json', {'Version': 1, **credential})
    private_write(output / 'complete.json', {'temporaryAccessPrepared': True, 'bucket': BUCKET,
                                             'effectiveDeadline': deadline, 'permanentKeysCreated': False})
    return {'temporaryAccessPrepared': True, 'effectiveDeadline': deadline, 'automaticRetryAllowed': False}


def cleanup(output):
    check_owner()
    plan = json.loads((output / 'plan.json').read_text())
    if plan['account'] != ACCOUNT or plan['bucket'] != BUCKET:
        raise SafeFailure('unexpected_cleanup_plan')
    for kind, name in plan['roles'].items():
        if not (output / f'{kind}-created.json').exists():
            continue  # Ambiguous create is deliberately left for inspection.
        role = aws('iam', 'get-role', '--role-name', name, missing_ok=True)
        if role is None:
            continue
        if role['Role']['AssumeRolePolicyDocument'] != plan['trust']:
            raise SafeFailure('cleanup_trust_changed')
        aws('iam', 'delete-role-policy', '--role-name', name, '--policy-name', 'BucketOnlyUntilDeadline')
        aws('iam', 'delete-role', '--role-name', name)
    return {'testRolesRemoved': True, 'credentialsExpireAutomatically': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--apply', action='store_true')
    group.add_argument('--cleanup', action='store_true')
    group.add_argument('--resume', action='store_true')
    parser.add_argument('--output', type=Path, default=PRIVATE / 'temporary-access')
    args = parser.parse_args()
    phase = 'plan'
    try:
        if args.apply or args.cleanup or args.resume:
            output = args.output.absolute()
            for parent in (output, *output.parents):
                if parent.is_symlink():
                    raise SafeFailure('symlink_output')
            if PRIVATE not in output.parents:
                raise SafeFailure('output_outside_private_lab')
            phase = 'cleanup' if args.cleanup else 'resume' if args.resume else 'apply'
            result = cleanup(output) if args.cleanup else resume(output) if args.resume else apply(output)
        else:
            result = {'account': ACCOUNT, 'bucket': BUCKET, 'ownerTrust': OWNER,
                      'roles': ['writer', 'recovery'], 'sessionSeconds': 3600,
                      'policyDeadlineMinutes': 60, 'permanentKeysCreated': False,
                      'defaultMode': 'offline_plan', 'changesBucket': False}
        print(json.dumps(result))
        return 0
    except Exception as error:
        print(json.dumps({'failed': True, 'phase': phase, 'automaticRetryAllowed': False,
                          'errorCode': str(error) if isinstance(error, SafeFailure) else 'local_or_response_validation',
                          'rawErrorsSuppressed': True, 'inspectPrivatePlanBeforeRetry': True}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
