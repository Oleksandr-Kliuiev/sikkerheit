"""Create only the approved company journal and bounded API-only IAM users. No paid-plan operations."""
import argparse
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys

from pilot_common import ROOT, WORK, ACCOUNT, AWS_BUCKET, is_permanent, plan, private_json, private_write, timestamp
import aws_temporary_access as owner

OUT = WORK / 'aws'


def aws(service, operation, *arguments, missing_ok=False):
    region = 'us-east-1' if service in ('iam', 'freetier') else 'eu-north-1'
    endpoints = {'iam': 'https://iam.amazonaws.com', 'freetier': 'https://freetier.us-east-1.amazonaws.com',
                 's3api': 'https://s3.eu-north-1.amazonaws.com', 'sts': 'https://sts.eu-north-1.amazonaws.com'}
    if service not in endpoints:
        raise ValueError('service_refused')
    endpoint_args = [] if service == 'freetier' else ['--endpoint-url', endpoints[service]]
    result = subprocess.run([str(owner.CLI), service, operation, *arguments, '--profile', owner.PROFILE,
                             '--region', region, *endpoint_args, '--output', 'json', '--no-cli-pager'],
                            env=owner.environment(), capture_output=True, timeout=60)
    if result.returncode:
        if missing_ok and b'(NoSuchEntity)' in result.stderr:
            return None
        code = re.search(rb'\(([A-Za-z0-9_.-]{1,80})\)', result.stderr)
        raise ValueError(service + '_' + operation + '_' + (code.group(1).decode() if code else 'failed'))
    return json.loads(result.stdout) if result.stdout.strip() else {}


def document(name, value):
    path = OUT / name
    if not path.exists():
        private_write(path, value)
    elif private_json(path) != value:
        raise ValueError('recorded_document_mismatch')
    return 'file://' + str(path.resolve())


def free_plan():
    value = aws('freetier', 'get-account-plan-state')
    if is_permanent(plan()):
        # A permanent plan accepts FREE or PAID; only the account identity is checked here.
        if value.get('accountId') != ACCOUNT:
            raise ValueError('aws_account_mismatch')
        return value
    if (value.get('accountId') != ACCOUNT or value.get('accountPlanType') != 'FREE'
            or value.get('accountPlanStatus') != 'ACTIVE'
            or value.get('accountPlanRemainingCredits', {}).get('unit') != 'USD'
            or value['accountPlanRemainingCredits']['amount'] < 90
            or timestamp(value['accountPlanExpirationDate']) < timestamp(plan()['recoveryUntil'])):
        raise ValueError('free_plan_gate_closed')
    return value


def policy(kind):
    value = plan()
    name = 'runtime-policy.json' if kind == 'writer' else 'restore-policy.json'
    result = json.loads((ROOT / 'infra/vps/s3' / name).read_text().replace('BUCKET_NAME', AWS_BUCKET))
    plan_read = {'Effect': 'Allow', 'Action': 'freetier:GetAccountPlanState', 'Resource': '*'}
    outside = {'Effect': 'Deny', 'Action': 's3:*', 'NotResource': ['arn:aws:s3:::' + AWS_BUCKET, 'arn:aws:s3:::' + AWS_BUCKET + '/*']}
    if is_permanent(value):
        # Same least-privilege scope and the same outside-bucket deny, without any date.
        result['Statement'].extend([plan_read, outside])
        return result
    cutoff = value['endsAt'] if kind == 'writer' else value['recoveryUntil']
    for statement in result['Statement']:
        if statement['Effect'] == 'Allow':
            statement['Condition'] = {'DateLessThan': {'aws:CurrentTime': cutoff}}
    plan_read['Condition'] = {'DateLessThan': {'aws:CurrentTime': cutoff}}
    result['Statement'].extend([
        plan_read,
        outside,
        {'Effect': 'Deny', 'Action': '*', 'Resource': '*',
         'Condition': {'DateGreaterThanEquals': {'aws:CurrentTime': cutoff}}},
    ])
    return result


def bucket_setup():
    exists = any(b['Name'] == AWS_BUCKET for b in aws('s3api', 'list-buckets')['Buckets'])
    receipt = OUT / 'bucket-created.json'
    if not exists:
        if (OUT / 'bucket-create-attempt.json').exists():
            raise ValueError('ambiguous_bucket_create_inspect_before_retry')
        private_write(OUT / 'bucket-create-attempt.json', {'bucket': AWS_BUCKET, 'account': ACCOUNT})
        aws('s3api', 'create-bucket', '--bucket', AWS_BUCKET, '--create-bucket-configuration',
            'LocationConstraint=eu-north-1', '--object-lock-enabled-for-bucket', '--object-ownership', 'BucketOwnerEnforced')
        private_write(receipt, {'bucket': AWS_BUCKET, 'createdByThisRun': True})
    elif not receipt.exists():
        raise ValueError('existing_bucket_not_owned_by_run')
    prefix = ['--bucket', AWS_BUCKET, '--expected-bucket-owner', ACCOUNT]
    configurations = [
        ('put-public-access-block', '--public-access-block-configuration', 'public-access.json',
         {'BlockPublicAcls': True, 'IgnorePublicAcls': True, 'BlockPublicPolicy': True, 'RestrictPublicBuckets': True}),
        ('put-bucket-versioning', '--versioning-configuration', 'versioning.json', {'Status': 'Enabled'}),
        ('put-bucket-encryption', '--server-side-encryption-configuration', 'encryption.json',
         {'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]}),
        ('put-object-lock-configuration', '--object-lock-configuration', 'object-lock.json',
         json.loads((ROOT / 'infra/vps/s3/object-lock.json').read_text())),
        ('put-bucket-lifecycle-configuration', '--lifecycle-configuration', 'lifecycle.json',
         json.loads((ROOT / 'infra/vps/s3/lifecycle.json').read_text())),
        ('put-bucket-policy', '--policy', 'bucket-policy.json',
         json.loads((ROOT / 'infra/vps/s3/bucket-policy.json').read_text().replace('BUCKET_NAME', AWS_BUCKET))),
    ]
    for operation, field, name, value in configurations:
        aws('s3api', operation, *prefix, field, document(name, value))
    readback = {}
    for operation in ('get-public-access-block', 'get-bucket-versioning', 'get-bucket-encryption',
                      'get-object-lock-configuration', 'get-bucket-lifecycle-configuration', 'get-bucket-policy',
                      'get-bucket-ownership-controls'):
        readback[operation] = aws('s3api', operation, *prefix)
    if (readback['get-bucket-versioning'].get('Status') != 'Enabled'
            or readback['get-object-lock-configuration']['ObjectLockConfiguration']['Rule']['DefaultRetention']
            != {'Mode': 'COMPLIANCE', 'Days': 30}
            or not all(readback['get-public-access-block']['PublicAccessBlockConfiguration'].values())
            or readback['get-bucket-ownership-controls']['OwnershipControls']['Rules'] != [{'ObjectOwnership': 'BucketOwnerEnforced'}]):
        raise ValueError('bucket_readback_mismatch')
    private_write(OUT / ('bucket-readback-' + datetime.now(timezone.utc).strftime('%H%M%S') + '.json'), readback)


def identity_setup(kind):
    name = 'SikkerheitCompanyPilot-' + kind + '-20261022'
    policy_name = name + '-boundary'
    arn = f'arn:aws:iam::{ACCOUNT}:policy/{policy_name}'
    desired = policy(kind)
    ref = document(kind + '-policy.json', desired)
    boundary = aws('iam', 'get-policy', '--policy-arn', arn, missing_ok=True)
    if boundary is None:
        aws('iam', 'create-policy', '--policy-name', policy_name, '--policy-document', ref,
            '--description', 'Approved company pilot; bounded expiry and one journal bucket')
    else:
        current = aws('iam', 'get-policy-version', '--policy-arn', arn,
                      '--version-id', boundary['Policy']['DefaultVersionId'])['PolicyVersion']['Document']
        if current != desired:
            raise ValueError('existing_boundary_mismatch')
    user = aws('iam', 'get-user', '--user-name', name, missing_ok=True)
    if user is None:
        aws('iam', 'create-user', '--user-name', name, '--permissions-boundary', arn,
            '--tags', 'Key=SikkerheitPurpose,Value=CompanyPilot20261022')
    elif (user['User'].get('PermissionsBoundary', {}).get('PermissionsBoundaryArn') != arn
          or {'Key': 'SikkerheitPurpose', 'Value': 'CompanyPilot20261022'} not in user['User'].get('Tags', [])):
        raise ValueError('existing_user_not_owned_by_run')
    aws('iam', 'put-user-policy', '--user-name', name, '--policy-name', 'PilotScope', '--policy-document', ref)
    if (aws('iam', 'list-attached-user-policies', '--user-name', name)['AttachedPolicies']
            or aws('iam', 'list-groups-for-user', '--user-name', name)['Groups']
            or aws('iam', 'list-user-policies', '--user-name', name)['PolicyNames'] != ['PilotScope']
            or aws('iam', 'get-user-policy', '--user-name', name, '--policy-name', 'PilotScope')['PolicyDocument'] != desired):
        raise ValueError('user_permission_readback_mismatch')
    path = OUT / (kind + '-credential.json')
    if not path.exists():
        keys = aws('iam', 'list-access-keys', '--user-name', name)['AccessKeyMetadata']
        if keys or (OUT / (kind + '-key-attempt.json')).exists():
            raise ValueError('ambiguous_key_create_inspect_before_retry')
        private_write(OUT / (kind + '-key-attempt.json'), {'user': name, 'automaticRetry': False})
        key = aws('iam', 'create-access-key', '--user-name', name)['AccessKey']
        private_write(path, {'AccessKeyId': key['AccessKeyId'], 'SecretAccessKey': key['SecretAccessKey'],
                            'policyExpiresAt': plan()['endsAt'] if kind == 'writer' else plan()['recoveryUntil']})
    private_write(OUT / (kind + '-verified.json'), {'user': name, 'boundary': arn, 'scopeVerified': True,
                  'expiresAt': plan()['endsAt'] if kind == 'writer' else plan()['recoveryUntil'], 'apiOnly': True})


def apply():
    owner.check_owner()
    if is_permanent(plan()):
        # This one-shot setup writes dated policies; permanent policies come from pilot_permanent.py.
        raise ValueError('initial_setup_refused_on_permanent_plan')
    OUT.mkdir(mode=0o700, exist_ok=True)
    document('free-plan-before.json', free_plan())
    bucket_setup()
    for kind in ('writer', 'recovery'):
        if not (OUT / (kind + '-verified.json')).exists():
            identity_setup(kind)
    free_plan()
    private_write(OUT / 'complete.json', {'bucket': AWS_BUCKET, 'region': 'eu-north-1', 'freePlanPreserved': True,
                  'writerUntil': plan()['endsAt'], 'recoveryUntil': plan()['recoveryUntil'], 'runtimeConfigured': False})
    print(json.dumps(private_json(OUT / 'complete.json')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply-approved-pilot', action='store_true', required=True)
    parser.parse_args()
    try:
        apply()
    except Exception as error:
        safe = str(error) if isinstance(error, ValueError) and re.fullmatch('[a-zA-Z0-9_-]{1,120}', str(error)) else type(error).__name__
        print(json.dumps({'stopped': True, 'safeCode': safe, 'partialResultsPreserved': True}), file=sys.stderr)
        raise SystemExit(1)
