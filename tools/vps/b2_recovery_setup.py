#!/usr/bin/env python3
"""Owner-local separate read-only recovery key. Never copy this credential to the VPS."""
import argparse
import base64
import getpass
import http.client
import json
import os
from pathlib import Path
import ssl
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import b2_preflight as b2
import b2_inventory_setup as setup

PREFIX = 'restic-lab-20261018/'
CAPABILITIES = ['listBuckets', 'listFiles', 'readFiles']
OUTPUT = setup.OUTPUT.parent / 'recovery-key'


def plan():
    return {'bucket': setup.BUCKET, 'prefix': PREFIX, 'capabilities': CAPABILITIES,
            'validDurationInSeconds': setup.DURATION, 'credentialFile': str(OUTPUT / 'credentials.json'),
            'writeFiles': False, 'deleteVersions': False, 'shareFiles': False, 'changeBucketSettings': False,
            'storesMasterKey': False, 'productionReady': False}


def create(host, token, account_id):
    b2.endpoint('https://' + host, 'native')
    payload = {'accountId': account_id, 'keyName': 'sikkerheit-recovery-readonly-24h', 'bucketIds': [setup.BUCKET_ID],
               'namePrefix': PREFIX, 'capabilities': CAPABILITIES, 'validDurationInSeconds': setup.DURATION}
    connection = http.client.HTTPSConnection(host, timeout=30, context=ssl.create_default_context())
    try:
        connection.request('POST', '/b2api/v4/b2_create_key', json.dumps(payload).encode(),
                           {'Authorization': token, 'Content-Type': 'application/json'})
        response = connection.getresponse()
        if response.status != 200:
            error = b2.PreflightFailure('key_create_rejected')
            error.http_status, error.operation = response.status, 'b2_create_key'
            raise error
        data = response.read(b2.MAX_RESPONSE + 1)
        if len(data) > b2.MAX_RESPONSE:
            raise b2.PreflightFailure('response_too_large')
        return json.loads(data)
    finally:
        connection.close()


def verify_child(auth):
    storage = auth['apiInfo']['storageApi']
    b2.endpoint(storage['apiUrl'], 'native')
    b2.endpoint(storage['s3ApiUrl'], 's3')
    allowed = storage['allowed']
    if (set(allowed['capabilities']) != set(CAPABILITIES) or allowed.get('namePrefix') != PREFIX
            or allowed.get('buckets') != [{'id': setup.BUCKET_ID, 'name': setup.BUCKET}]):
        raise b2.PreflightFailure('key_scope')


def apply(owner_id, owner_key, output=OUTPUT, progress=None):
    progress = {} if progress is None else progress
    progress['stage'] = 'owner_bucket_validation'
    # Validate the existing bucket with read operations before granting any new access.
    diagnostic = setup.diagnose(owner_id, owner_key, {})
    required = ('diagnosticReadSucceeded', 'ownerCanCreateKeys', 'bucketMatched', 'private',
                'encryptionReadable', 'expectedEncryptionShape', 'lockReadable', 'objectLockEnabled',
                'lifecycleMatchesEmptyList')
    if not all(diagnostic.get(name) is True for name in required) or diagnostic.get('defaultRetentionConfigured') is not False:
        raise ValueError('Owner rights or synthetic bucket baseline is not verified')
    root = Path(output)
    if root.is_symlink() or any(parent.is_symlink() for parent in root.parents):
        raise ValueError('Unsafe credential directory')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.stat()
    if info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise ValueError('Private local directory required')
    descriptor = os.open(root / 'credentials.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w') as target:
        progress['stage'] = 'owner_authorization'
        basic = base64.b64encode((owner_id + ':' + owner_key).encode()).decode()
        auth = b2.request('api.backblazeb2.com', 'b2_authorize_account', 'Basic ' + basic)
        storage = auth['apiInfo']['storageApi']
        host = b2.endpoint(storage['apiUrl'], 'native')
        b2.endpoint(storage['s3ApiUrl'], 's3')
        if 'writeKeys' not in storage['allowed']['capabilities']:
            raise b2.PreflightFailure('owner_missing_write_keys')
        started = int(time.time() * 1000)
        progress['stage'] = 'key_create'
        key = create(host, auth['authorizationToken'], auth['accountId'])
        progress['stage'] = 'key_response'
        value = {'keyId': key['applicationKeyId'], 'applicationKey': key['applicationKey'],
                 'bucket': setup.BUCKET, 'prefix': PREFIX, 'endpoint': storage['s3ApiUrl']}
        json.dump(value, target)
        target.write('\n')
        target.flush()
        os.fsync(target.fileno())
    progress['stage'] = 'key_scope_and_expiry'
    expiry = key.get('expirationTimestamp')
    if (set(key['capabilities']) != set(CAPABILITIES) or key.get('bucketIds') != [setup.BUCKET_ID]
            or key.get('namePrefix') != PREFIX or type(expiry) is not int
            or not started < expiry <= started + (setup.DURATION + 30) * 1000):
        raise b2.PreflightFailure('key_scope')
    basic = base64.b64encode((value['keyId'] + ':' + value['applicationKey']).encode()).decode()
    progress['stage'] = 'child_authorization'
    verify_child(b2.request('api.backblazeb2.com', 'b2_authorize_account', 'Basic ' + basic))
    result = {**plan(), 'stage': 'complete', 'childKeyVerified': True, 'masterKeyStored': False,
              'independentRecoveryVerified': False, 'journalQualified': False, 'resticQualified': False}
    setup.save_diagnostic(result, root)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    print(json.dumps(plan(), indent=2))
    if not args.apply:
        return 0
    if not sys.stdin.isatty():
        parser.error('Run locally in an interactive terminal')
    print('Grants read ONLY to the synthetic prefix above for 24 hours. No version deletion, sharing or settings changes.')
    if input('Type CREATE RECOVERY KEY to authorize this exact access: ') != 'CREATE RECOVERY KEY':
        print('Cancelled. No credential input or API calls.')
        return 1
    progress = {}
    try:
        result = apply(getpass.getpass('Master key ID (hidden): '), getpass.getpass('Master application key (hidden): '), progress=progress)
        print('Recovery read-only key verified. Restore has NOT run yet.' if result['childKeyVerified'] else 'Not verified.')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, OSError, http.client.HTTPException) as error:
        failure = {**setup.safe_failure(error), **progress}
        try:
            print('Sanitized diagnostic: ' + str(setup.save_diagnostic(failure, OUTPUT)), file=sys.stderr)
        except (OSError, ValueError):
            pass
        print('Stopped: ' + failure['errorCode'] + ', stage=' + progress.get('stage', 'input')
              + '. No secrets logged; do not retry creation automatically.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
