"""Synthetic-only negative checks, fixed AWS test bucket; never outputs credentials.

The optional lock verifier can delete only the exact protected synthetic version.
IAM simulation must allow that delete before S3 COMPLIANCE rejection is counted.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aws_temporary_access as setup

LAB = setup.PRIVATE / 'temporary-access-live'


def read_private(path):
    for item in (path, *path.parents):
        if item.is_symlink():
            raise setup.SafeFailure('symlink_input')
    if path.stat().st_mode & 0o077 or path.stat().st_uid != os.getuid() or path.stat().st_size > 65536:
        raise setup.SafeFailure('unsafe_private_input')
    return json.loads(path.read_text())


def session_environment(path):
    value = read_private(path)
    expiry = datetime.fromisoformat(value['Expiration'].replace('Z', '+00:00'))
    now = datetime.now(timezone.utc)
    if value['Version'] != 1 or not value['AccessKeyId'].startswith('ASIA') or not value['SessionToken'] \
            or not now + timedelta(minutes=2) < expiry <= now + timedelta(hours=2):
        raise setup.SafeFailure('invalid_session')
    env = setup.environment()
    env.update(AWS_CONFIG_FILE=str(LAB / 'no-config'), AWS_SHARED_CREDENTIALS_FILE=str(LAB / 'no-credentials'),
               AWS_ACCESS_KEY_ID=value['AccessKeyId'], AWS_SECRET_ACCESS_KEY=value['SecretAccessKey'],
               AWS_SESSION_TOKEN=value['SessionToken'])
    return env


def s3(session, operation, *args, denied=False):
    result = subprocess.run([str(setup.CLI), 's3api', operation, '--bucket', setup.BUCKET, *args,
                             '--region', 'eu-north-1', '--endpoint-url', 'https://s3.eu-north-1.amazonaws.com',
                             '--output', 'json', '--no-cli-pager'], env=session_environment(session),
                            capture_output=True, timeout=45, check=False)
    if denied:
        named = b'(AccessDenied)' in result.stderr
        # HEAD has no XML error body; AWS CLI reports the HTTP status as its code.
        head_forbidden = operation == 'head-object' and b'(403)' in result.stderr
        if result.returncode == 0 or not (named or head_forbidden):
            raise setup.SafeFailure(operation + '_expected_AccessDenied')
        return {'operation': operation, 'denied': True, 'code': 'AccessDenied' if named else '403'}
    if result.returncode:
        raise setup.SafeFailure(operation + '_failed')
    return json.loads(result.stdout) if result.stdout.strip() else {}


def fixture():
    receipt = read_private(LAB / 'synthetic-receipt.json')
    record = receipt['record']
    if receipt['bucket'] != setup.BUCKET or record['CorrelationId'] != 'sikkerheit-synthetic-aws-probe':
        raise setup.SafeFailure('not_synthetic_fixture')
    timestamp = record['OccurredAt']
    match = re.fullmatch(r'(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{1,7})(?:\+00:00|Z)', timestamp)
    if not match:
        raise setup.SafeFailure('unexpected_fixture_time')
    parts = match.groups()
    key = ''.join(parts[:3]) + 'T' + ''.join(parts[3:6]) + parts[6].ljust(7, '0') + 'Z-' \
        + uuid.UUID(record['Id']).hex + '.json'
    return key


def verify_access():
    key = fixture()
    head = s3(LAB / 'recovery-session.json', 'head-object', '--key', key)
    version = head['VersionId']
    if head.get('ObjectLockMode') != 'COMPLIANCE' or head.get('ServerSideEncryption') != 'AES256' \
            or not version or version == 'null':
        raise setup.SafeFailure('not_protected_version')
    setup.private_write(LAB / 'object-version.json', {'bucket': setup.BUCKET, 'key': key, 'version': version})
    results = {}
    for kind in ('writer', 'recovery'):
        for exact in (False, True):
            args = ['--key', key] + (['--version-id', version] if exact else [])
            results[kind + ('_delete_version' if exact else '_delete_marker')] = s3(
                LAB / f'{kind}-session.json', 'delete-object', *args, denied=True)
    # This request has valid write headers. If write were allowed, If-None-Match
    # would yield 412; expected IAM rejection is 403 AccessDenied instead.
    body = LAB / 'denial-body.json'
    setup.private_write(body, {'synthetic': True})
    # A previously stored retain-until may now be less than 30 days away.
    # Keep this negative write within the allowed interval at request time.
    retain_until = (datetime.now(timezone.utc) + timedelta(days=30, minutes=1)).isoformat(timespec='seconds')
    results['recovery_write'] = s3(LAB / 'recovery-session.json', 'put-object', '--key', key,
        '--body', str(body), '--if-none-match', '*', '--server-side-encryption', 'AES256',
        '--object-lock-mode', 'COMPLIANCE', '--object-lock-retain-until-date', retain_until,
        '--checksum-algorithm', 'SHA256', denied=True)
    restored = read_private(LAB / 'synthetic-receipt.json.restored.json')
    original = read_private(LAB / 'synthetic-receipt.json')
    if restored != original:
        raise setup.SafeFailure('independent_restore_mismatch')
    results['independent_restore_matches'] = True
    results['restored_sha256'] = hashlib.sha256((LAB / 'synthetic-receipt.json.restored.json').read_bytes()).hexdigest()
    setup.private_write(LAB / 'access-denials-result.json', results)
    return results


def prepare_lock():
    descriptor = read_private(LAB / 'object-version.json')
    if descriptor['bucket'] != setup.BUCKET or descriptor['key'] != fixture():
        raise setup.SafeFailure('unexpected_lock_fixture')
    setup.check_owner()
    directory = LAB / 'lock-verifier'
    directory.mkdir(mode=0o700)
    deadline = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(timespec='seconds')
    trust, _ = setup.policies(deadline)
    name = 'SikkerheitJournalTest-lock-' + uuid.uuid4().hex[:10]
    policy = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow',
        'Action': ['s3:GetObjectVersion', 's3:DeleteObjectVersion'],
        'Resource': f'arn:aws:s3:::{setup.BUCKET}/{descriptor["key"]}',
        'Condition': {'StringEquals': {'s3:VersionId': descriptor['version']},
                      'DateLessThan': {'aws:CurrentTime': deadline}}}]}
    setup.private_write(directory / 'plan.json', {'role': name, 'trust': trust, 'policy': policy})
    setup.aws('iam', 'create-role', '--role-name', name, '--max-session-duration', '3600',
              '--assume-role-policy-document', json.dumps(trust))
    setup.private_write(directory / 'created.json', {'role': name})
    setup.aws('iam', 'put-role-policy', '--role-name', name, '--policy-name', 'ExactSyntheticVersionOnly',
              '--policy-document', json.dumps(policy))
    return {'lockVerifierPrepared': True, 'scope': 'one_exact_synthetic_object_version', 'deadline': deadline}


def verify_lock():
    setup.check_owner()
    directory = LAB / 'lock-verifier'
    plan = read_private(directory / 'plan.json')
    descriptor = read_private(LAB / 'object-version.json')
    name = plan['role']
    actual = setup.aws('iam', 'get-role', '--role-name', name)['Role']
    policy = setup.aws('iam', 'get-role-policy', '--role-name', name,
                       '--policy-name', 'ExactSyntheticVersionOnly')['PolicyDocument']
    if actual['AssumeRolePolicyDocument'] != plan['trust'] or policy != plan['policy']:
        raise setup.SafeFailure('lock_role_readback_mismatch')
    context = [{'ContextKeyName': 's3:VersionId', 'ContextKeyValues': [descriptor['version']], 'ContextKeyType': 'string'},
               {'ContextKeyName': 'aws:RequestedRegion', 'ContextKeyValues': ['eu-north-1'], 'ContextKeyType': 'string'},
               {'ContextKeyName': 'aws:PrincipalArn', 'ContextKeyValues': [actual['Arn']], 'ContextKeyType': 'string'},
               {'ContextKeyName': 'aws:PrincipalAccount', 'ContextKeyValues': [setup.ACCOUNT], 'ContextKeyType': 'string'},
               {'ContextKeyName': 'aws:SecureTransport', 'ContextKeyValues': ['true'], 'ContextKeyType': 'boolean'},
               {'ContextKeyName': 'aws:CurrentTime', 'ContextKeyValues': [datetime.now(timezone.utc).isoformat()],
                'ContextKeyType': 'date'}]
    simulation = setup.aws('iam', 'simulate-principal-policy', '--policy-source-arn', actual['Arn'],
        '--action-names', 's3:DeleteObjectVersion', '--resource-arns', policy['Statement'][0]['Resource'],
        '--context-entries', json.dumps(context))
    if any(item['EvalDecision'] != 'allowed' for item in simulation['EvaluationResults']) \
            or len(simulation['EvaluationResults']) != 1:
        raise setup.SafeFailure('identity_delete_not_allowed_cannot_prove_lock')
    if not (directory / 'simulation.json').exists():
        setup.private_write(directory / 'simulation.json', simulation)
    session = directory / 'session.json'
    if not session.exists():
        response = setup.aws('sts', 'assume-role', '--role-arn', actual['Arn'],
            '--role-session-name', 'sikkerheit-lock-verification', '--duration-seconds', '900',
            '--policy', json.dumps(policy))
        setup.private_write(session, {'Version': 1, **response['Credentials']})
    # A positive read confirms credentials, resource and version are valid.
    s3(session, 'head-object', '--key', descriptor['key'], '--version-id', descriptor['version'])
    result = s3(session, 'delete-object', '--key', descriptor['key'], '--version-id', descriptor['version'], denied=True)
    result.update(identityPolicyAllowsDelete=True, complianceDeleteRejected=True)
    remaining = s3(LAB / 'recovery-session.json', 'head-object', '--key', descriptor['key'], '--version-id', descriptor['version'])
    result.update(protectedVersionStillReadable=True, retentionUntil=remaining['ObjectLockRetainUntilDate'])
    setup.private_write(directory / 'result.json', result)
    return result


def cleanup_lock():
    setup.check_owner()
    plan = read_private(LAB / 'lock-verifier/plan.json')
    name = plan['role']
    if not re.fullmatch(r'SikkerheitJournalTest-lock-[0-9a-f]{10}', name):
        raise setup.SafeFailure('unexpected_cleanup_role')
    actual = setup.aws('iam', 'get-role', '--role-name', name)['Role']
    if actual['AssumeRolePolicyDocument'] != plan['trust']:
        raise setup.SafeFailure('cleanup_trust_changed')
    setup.aws('iam', 'delete-role-policy', '--role-name', name, '--policy-name', 'ExactSyntheticVersionOnly')
    setup.aws('iam', 'delete-role', '--role-name', name)
    return {'lockVerifierRoleRemoved': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['plan', 'verify-access', 'prepare-lock', 'verify-lock', 'cleanup-lock'])
    args = parser.parse_args()
    try:
        actions = {'verify-access': verify_access, 'prepare-lock': prepare_lock,
                   'verify-lock': verify_lock, 'cleanup-lock': cleanup_lock}
        result = actions[args.mode]() if args.mode != 'plan' else {
            'bucket': setup.BUCKET, 'defaultUploads': 0, 'permanentKeys': False,
            'lockVerifierScope': 'one_exact_protected_synthetic_version', 'lockSessionSeconds': 900}
        print(json.dumps(result))
        return 0
    except Exception as error:
        print(json.dumps({'failed': True, 'stage': args.mode, 'automaticRetryAllowed': False,
                          'errorCode': str(error) if isinstance(error, setup.SafeFailure) else 'local_or_response_validation'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
