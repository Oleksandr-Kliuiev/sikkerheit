#!/usr/bin/env python3
"""Owner-local creation of one 24-hour, metadata-only key for the existing B2 test bucket."""
import argparse
import base64
from contextlib import ExitStack
import getpass
import http.client
import json
import os
from pathlib import Path
import ssl
import socket
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import b2_preflight as b2

BUCKET = 'sikkerheit-test-backup-20261018'
BUCKET_ID = 'd2130a7ba86b520ba8130118'
CAPABILITIES = sorted(b2.READ_CAPABILITIES | {'readBucketLifecycleRules'})
DURATION = 86400
OUTPUT = Path(__file__).resolve().parents[2] / '.dev/b2-20261018/exact-inventory-key'


def plan():
    return {'bucket': BUCKET, 'bucketId': BUCKET_ID, 'capabilities': CAPABILITIES,
            'validDurationInSeconds': DURATION, 'credentialFile': str(OUTPUT / 'credentials.json'),
            'masterKeyStored': False, 'uploads': False, 'productionReady': False}


def create_key(host, authorization, account_id):
    b2.endpoint('https://' + host, 'native')
    payload = {'accountId': account_id, 'keyName': 'sikkerheit-exact-inventory-24h',
               'bucketIds': [BUCKET_ID], 'capabilities': CAPABILITIES, 'validDurationInSeconds': DURATION}
    connection = http.client.HTTPSConnection(host, timeout=30, context=ssl.create_default_context())
    try:
        connection.request('POST', '/b2api/v4/b2_create_key', json.dumps(payload).encode(),
                           {'Authorization': authorization, 'Content-Type': 'application/json'})
        response = connection.getresponse()
        if response.status != 200:
            error = b2.PreflightFailure('key_create_rejected')
            error.http_status = response.status
            error.operation = 'b2_create_key'
            raise error
        data = response.read(b2.MAX_RESPONSE + 1)
        if len(data) > b2.MAX_RESPONSE:
            raise ValueError('Oversized response')
        return json.loads(data)
    finally:
        connection.close()


def apply(owner_id, owner_key, output=OUTPUT, progress=None):
    progress = {} if progress is None else progress
    progress['stage'] = 'local_reservation'
    # An existing result blocks the attempt; reserve exclusively just before create, after read-only validation.
    output = Path(output)
    if output.is_symlink() or any(parent.is_symlink() for parent in output.parents):
        raise ValueError('Unsafe destination')
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = output.stat()
    if info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise ValueError('Destination must be a private directory owned by the current user')
    if (output / 'credentials.json').exists() or (output / 'credentials.json').is_symlink():
        raise FileExistsError('Existing credential reservation')
    with ExitStack() as resources:
        progress['stage'] = 'owner_authorization'
        authorization = 'Basic ' + base64.b64encode((owner_id + ':' + owner_key).encode()).decode()
        auth = b2.request('api.backblazeb2.com', 'b2_authorize_account', authorization)
        progress['stage'] = 'owner_response'
        storage = auth['apiInfo']['storageApi']
        host = b2.endpoint(storage['apiUrl'], 'native')
        b2.endpoint(storage['s3ApiUrl'], 's3')
        progress['ownerCanCreateKeys'] = 'writeKeys' in storage['allowed']['capabilities']
        if not progress['ownerCanCreateKeys']:
            raise b2.PreflightFailure('owner_missing_write_keys')
        progress['stage'] = 'bucket_inventory'
        buckets = b2.request(host, 'b2_list_buckets', auth['authorizationToken'],
                             {'accountId': auth['accountId'], 'bucketId': BUCKET_ID})['buckets']
        if len(buckets) != 1 or buckets[0].get('bucketName') != BUCKET or buckets[0].get('bucketId') != BUCKET_ID:
            raise ValueError('Wrong account or bucket')
        bucket = buckets[0]
        progress['stage'] = 'bucket_safety_checks'
        lock = bucket.get('fileLockConfiguration', {})
        encryption = bucket.get('defaultServerSideEncryption', {})
        if (bucket.get('bucketType') != 'allPrivate' or bucket.get('lifecycleRules') != []
                or lock.get('isClientAuthorizedToRead') is not True
                or (lock.get('value') or {}).get('isFileLockEnabled') is not True
                or encryption.get('isClientAuthorizedToRead') is not True
                or encryption.get('value') != {'algorithm': 'AES256', 'mode': 'SSE-B2'}):
            raise ValueError('Test bucket protection is not verified')
        descriptor = os.open(output / 'credentials.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        target = resources.enter_context(os.fdopen(descriptor, 'w'))
        created_at = int(time.time() * 1000)
        progress['stage'] = 'key_create'
        key = create_key(host, auth['authorizationToken'], auth['accountId'])
        progress['stage'] = 'key_response'
        if not isinstance(key.get('applicationKeyId'), str) or not isinstance(key.get('applicationKey'), str):
            raise ValueError('Invalid key response')
        # Preserve returned credentials privately even if subsequent verification fails; never print them.
        json.dump({'keyId': key['applicationKeyId'], 'applicationKey': key['applicationKey']}, target)
        target.write('\n')
        target.flush()
        os.fsync(target.fileno())
    allowed = key.get('capabilities')
    progress['stage'] = 'child_scope_and_expiry'
    expiry = key.get('expirationTimestamp')
    if (not isinstance(allowed, list) or set(allowed) != set(CAPABILITIES)
            or key.get('bucketIds') != [BUCKET_ID] or key.get('namePrefix') not in (None, '')
            or type(expiry) is not int or not created_at < expiry <= created_at + (DURATION + 30) * 1000):
        raise ValueError('Created key permissions did not match the requested boundary')
    # Re-authorize with the child key and use the same strict read-only preflight.
    progress['stage'] = 'child_inventory'
    result = b2.inventory(key['applicationKeyId'], key['applicationKey'], BUCKET)
    descriptor = os.open(output / 'inventory.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w') as report:
        json.dump(result, report, indent=2)
        report.write('\n')
    progress['stage'] = 'complete'
    return result


def diagnose(owner_id, owner_key, progress):
    """No create/update/delete calls. Accepts an existing owner or read-only credential for inspection only."""
    progress['stage'] = 'owner_authorization'
    authorization = 'Basic ' + base64.b64encode((owner_id + ':' + owner_key).encode()).decode()
    auth = b2.request('api.backblazeb2.com', 'b2_authorize_account', authorization)
    progress['stage'] = 'owner_response'
    storage = auth['apiInfo']['storageApi']
    host = b2.endpoint(storage['apiUrl'], 'native')
    b2.endpoint(storage['s3ApiUrl'], 's3')
    capabilities = storage['allowed']['capabilities']
    # Emit booleans only: never raw authorize responses or arbitrary capability strings.
    progress.update(ownerAuthorizationSucceeded=True, euEndpointVerified=True,
                    ownerCanCreateKeys='writeKeys' in capabilities, keyGrantsSharing='shareFiles' in capabilities)
    progress['stage'] = 'bucket_inventory'
    buckets = b2.request(host, 'b2_list_buckets', auth['authorizationToken'],
                         {'accountId': auth['accountId'], 'bucketId': BUCKET_ID})['buckets']
    progress['bucketMatched'] = (len(buckets) == 1 and buckets[0].get('bucketName') == BUCKET
                                 and buckets[0].get('bucketId') == BUCKET_ID)
    if not progress['bucketMatched']:
        return {**progress, 'diagnosticReadSucceeded': False}
    progress['stage'] = 'bucket_safety_checks'
    bucket = buckets[0]
    encryption = bucket.get('defaultServerSideEncryption') or {}
    lock = bucket.get('fileLockConfiguration') or {}
    value = lock.get('value') or {}
    rules = bucket.get('lifecycleRules')
    progress.update(private=bucket.get('bucketType') == 'allPrivate',
                    encryptionReadable=encryption.get('isClientAuthorizedToRead') is True,
                    expectedEncryptionShape=encryption.get('value') == {'algorithm': 'AES256', 'mode': 'SSE-B2'},
                    lockReadable=lock.get('isClientAuthorizedToRead') is True,
                    objectLockEnabled=value.get('isFileLockEnabled') is True,
                    defaultRetentionConfigured=(value.get('defaultRetention') or {}).get('mode') is not None,
                    lifecycleIsList=isinstance(rules, list), lifecycleMatchesEmptyList=rules == [],
                    lifecycleRuleCount=len(rules) if isinstance(rules, list) else None)
    # Describe why a strict empty-list guard might reject Keep all versions; no prefix/content is exposed.
    if isinstance(rules, list):
        progress['lifecycleRulesSummary'] = [
            {'coversAllNames': rule.get('fileNamePrefix') == '',
             'hidesCurrentVersions': rule.get('daysFromUploadingToHiding') is not None,
             'deletesHiddenVersions': rule.get('daysFromHidingToDeleting') is not None,
             'cancelsUnfinishedUploads': rule.get('daysFromStartingToCancelingUnfinishedLargeFiles') is not None,
             'hasUnknownFields': bool(set(rule) - {'fileNamePrefix', 'daysFromUploadingToHiding',
                 'daysFromHidingToDeleting', 'daysFromStartingToCancelingUnfinishedLargeFiles'})}
            for rule in rules if isinstance(rule, dict)]
    return {**progress, 'stage': 'diagnostic_complete', 'diagnosticReadSucceeded': True}


def safe_failure(error):
    if isinstance(error, b2.PreflightFailure):
        result = b2.failure_report(error.code, getattr(error, 'http_status', None), getattr(error, 'operation', None))
        if getattr(error, 'operation', None) == 'b2_create_key':
            result['operation'] = 'b2_create_key'
        return result
    if isinstance(error, FileExistsError):
        return b2.failure_report('existing_local_result')
    if isinstance(error, ssl.SSLError):
        return b2.failure_report('tls_failed')
    if isinstance(error, socket.gaierror):
        return b2.failure_report('dns_failed')
    if isinstance(error, TimeoutError):
        return b2.failure_report('network_timeout')
    if isinstance(error, (OSError, http.client.HTTPException)):
        return b2.failure_report('network_failed')
    if isinstance(error, KeyError) and len(error.args) == 1 and isinstance(error.args[0], str) and error.args[0] in (
            'apiInfo', 'storageApi', 'allowed', 'capabilities', 'buckets', 'accountId', 'authorizationToken', 'apiUrl', 's3ApiUrl'):
        return {**b2.failure_report('response_invalid'), 'missingField': error.args[0]}
    return b2.failure_report('response_invalid')


def save_diagnostic(value, root=OUTPUT):
    root = Path(root)
    if root.is_symlink() or any(parent.is_symlink() for parent in root.parents):
        raise ValueError('Unsafe diagnostic directory')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.stat()
    if info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise ValueError('Unsafe diagnostic permissions')
    path = root / ('diagnostic-' + uuid.uuid4().hex + '.json')
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w') as report:
        json.dump({'format': 'sikkerheit-b2-setup-diagnostic-v1', 'keyCreationRetried': False,
                   **value, 'productionReady': False, 'journalQualified': False, 'resticQualified': False}, report, indent=2)
        report.write('\n')
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--apply', action='store_true', help='Owner-run creation; requires a local confirmation and hidden input')
    mode.add_argument('--diagnose', action='store_true', help='Read-only diagnosis; NEVER creates or changes keys')
    args = parser.parse_args()
    if args.diagnose:
        print(json.dumps({'mode': 'read_only_diagnosis', 'bucket': BUCKET,
                          'operations': ['b2_authorize_account', 'b2_list_buckets'],
                          'createsKeys': False, 'storesCredentials': False}, indent=2))
    else:
        print(json.dumps(plan(), indent=2))
    if not args.apply and not args.diagnose:
        return 0
    if not sys.stdin.isatty():
        parser.error('Run locally in an interactive terminal')
    if args.diagnose:
        print('READ-ONLY DIAGNOSIS: authorize and list bucket metadata only. No key creation or credential storage.')
    else:
        print('Creates ONE metadata-only key for 24 hours. No shareFiles, file read/write/delete, or other buckets.')
        print('Owner/master credential stays in process memory. Only the child key is saved in the private directory above.')
        if input('Type CREATE INVENTORY KEY to authorize this exact access: ') != 'CREATE INVENTORY KEY':
            print('Cancelled; no credentials requested and no API calls made.')
            return 1
    progress = {}
    try:
        key_id = getpass.getpass('Existing owner/master key ID (hidden): ')
        key = getpass.getpass('Existing owner/master application key (hidden): ')
        if args.diagnose:
            result = diagnose(key_id, key, progress)
            path = save_diagnostic({**result, 'mode': 'read_only_diagnosis'})
            print('Read-only diagnostic saved: ' + str(path))
            return 0 if result['diagnosticReadSucceeded'] else 1
        result = apply(key_id, key, progress=progress)
        print('Inventory passed.' if result['inventoryPassed'] else 'Inventory did not pass; inspect the sanitized report.')
        return 0 if result['inventoryPassed'] else 1
    except (ValueError, KeyError, TypeError, AttributeError, OSError, http.client.HTTPException) as error:
        failure = {**safe_failure(error), **progress, 'mode': 'read_only_diagnosis' if args.diagnose else 'create'}
        try:
            print('Safe diagnostic saved: ' + str(save_diagnostic(failure)), file=sys.stderr)
        except (OSError, ValueError):
            print('Unable to save diagnostic; errorCode=' + failure['errorCode'], file=sys.stderr)
        print('Stopped: errorCode=' + failure['errorCode'] + ', stage=' + progress.get('stage', 'input')
              + (', HTTP ' + str(failure['httpStatus']) if 'httpStatus' in failure else '')
              + '. No raw responses or credentials are logged. Do not retry key creation automatically.', file=sys.stderr)
        if failure['errorCode'] == 'owner_missing_write_keys':
            print('The entered key can authenticate but cannot create keys. Use the saved pair from Master Application Key, '
                  'not Your Application Keys. Do not regenerate the master key without a separate decision.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
