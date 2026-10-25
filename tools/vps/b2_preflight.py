#!/usr/bin/env python3
"""Read-only B2 EU inventory. Never qualifies the production journal or uploads backups."""
import argparse
import base64
from datetime import datetime, timezone
import getpass
import http.client
import json
import re
import socket
import ssl
import sys
from urllib.parse import urlsplit

READ_CAPABILITIES = frozenset({'listBuckets', 'readBuckets', 'readBucketEncryption',
                               'readBucketRetentions'})
ALLOWED_READ_CAPABILITIES = READ_CAPABILITIES | frozenset({
    'readBucketLifecycleRules', 'readBucketReplications', 'readBucketNotifications', 'readBucketLogging',
    'listFiles', 'readFiles', 'readFileRetentions', 'readFileLegalHolds'})
MAX_RESPONSE = 1024 * 1024
ERRORS = {
    'owner_missing_write_keys': 'Введённый ключ не имеет writeKeys. Нужна сохранённая пара из Master Application Key.',
    'key_create_rejected': 'B2 отклонил создание ключа; HTTP-код сохранён, автоматический retry запрещён.',
    'existing_local_result': 'Локальный результат уже существует; не перезаписывать и не повторять создание ключа.',
    'endpoint_rejected': 'Проверьте EU Central и адрес API; перенаправления запрещены.',
    'key_grants_sharing': 'Ключ содержит shareFiles. Нужен точный inventory key без права выдавать ссылки.',
    'key_permissions': 'Права ключа не соответствуют разрешённому набору read-only.',
    'key_scope': 'Ключ должен быть ограничен ровно указанным bucket, без file prefix.',
    'bucket_mismatch': 'Ответ не соответствует указанному bucket.',
    'response_too_large': 'API вернул слишком большой ответ; проверка остановлена.',
    'response_invalid': 'Неожиданный ответ API; исходное содержимое скрыто.',
    'dns_failed': 'Не удалось определить адрес API. Проверьте DNS и сеть.',
    'tls_failed': 'Ошибка проверки TLS. Проверка сертификатов остаётся включённой.',
    'network_timeout': 'Истекло время ожидания API; ключ не перевыпускайте.',
    'network_failed': 'Ошибка соединения с API; ключ не перевыпускайте.',
}


class PreflightFailure(ValueError):
    def __init__(self, code):
        if code not in ERRORS:
            raise ValueError('Invalid diagnostic code')
        self.code = code
        super().__init__(code)


def failure_report(code, http_status=None, operation=None):
    # Only fixed codes, bounded integers and an operation allowlist may cross the diagnostic boundary.
    result = {'format': 'sikkerheit-b2-inventory-v1', 'inventoryPassed': False,
              'productionReady': False, 'journalQualified': False, 'resticQualified': False, 'errorCode': code}
    if type(http_status) is int and 100 <= http_status <= 599:
        result['httpStatus'] = http_status
    if operation in ('b2_authorize_account', 'b2_list_buckets'):
        result['operation'] = operation
    return result


def endpoint(value, kind):
    url = urlsplit(value)
    pattern = r'api(?:[0-9]+)?\.backblazeb2\.com' if kind == 'native' else r's3\.eu-central-[0-9]+\.backblazeb2\.com'
    if (url.scheme != 'https' or not re.fullmatch(pattern, url.netloc)
            or url.path not in ('', '/') or url.query or url.fragment):
        raise PreflightFailure('endpoint_rejected')
    return url.hostname


def request(host, operation, authorization, payload=None):
    # A fixed operation allowlist, no redirects, no provider error bodies in logs.
    if operation not in ('b2_authorize_account', 'b2_list_buckets'):
        raise ValueError('Only read-only inventory operations are permitted')
    endpoint('https://' + host, 'native')
    body = None if payload is None else json.dumps(payload).encode()
    connection = http.client.HTTPSConnection(host, timeout=30, context=ssl.create_default_context())
    try:
        connection.request('GET' if body is None else 'POST', '/b2api/v4/' + operation, body,
                           {'Authorization': authorization, 'Content-Type': 'application/json'})
        response = connection.getresponse()
        if response.status != 200:
            error = PreflightFailure('response_invalid')
            error.http_status = response.status
            error.operation = operation
            raise error
        data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise PreflightFailure('response_too_large')
        return json.loads(data)
    finally:
        connection.close()


def scope(auth, bucket):
    storage = auth['apiInfo']['storageApi']
    endpoint(storage['apiUrl'], 'native')
    endpoint(storage['s3ApiUrl'], 's3')
    allowed = storage['allowed']
    capabilities = set(allowed['capabilities'])
    if 'shareFiles' in capabilities:
        raise PreflightFailure('key_grants_sharing')
    if not READ_CAPABILITIES.issubset(capabilities) or capabilities - ALLOWED_READ_CAPABILITIES:
        raise PreflightFailure('key_permissions')
    buckets = allowed['buckets']
    if (not isinstance(buckets, list) or len(buckets) != 1 or buckets[0].get('name') != bucket
            or not buckets[0].get('id') or allowed.get('namePrefix') not in (None, '')):
        raise PreflightFailure('key_scope')
    return storage, buckets[0]['id']


def assess(auth, response, bucket):
    storage, bucket_id = scope(auth, bucket)
    buckets = response['buckets']
    if len(buckets) != 1 or buckets[0].get('bucketId') != bucket_id or buckets[0].get('bucketName') != bucket:
        raise PreflightFailure('bucket_mismatch')
    item = buckets[0]
    encryption = item.get('defaultServerSideEncryption', {})
    lock = item.get('fileLockConfiguration', {})
    lock_value = lock.get('value') or {}
    keep_all = item.get('lifecycleRules') == []
    encrypted = (encryption.get('isClientAuthorizedToRead') is True
                 and encryption.get('value') == {'algorithm': 'AES256', 'mode': 'SSE-B2'})
    private = item.get('bucketType') == 'allPrivate'
    issues = []
    if not private:
        issues.append('bucket_not_private')
    if not encrypted:
        issues.append('default_encryption_not_verified')
    if not keep_all:
        issues.append('backup_history_expiry_or_missing_lifecycle')
    if lock.get('isClientAuthorizedToRead') is not True:
        issues.append('object_lock_settings_not_verified')
    elif lock_value.get('isFileLockEnabled') is not True:
        issues.append('object_lock_not_enabled')
    return {'format': 'sikkerheit-b2-inventory-v1', 'at': datetime.now(timezone.utc).isoformat(),
            'region': 'EU Central', 'endpoint': storage['s3ApiUrl'], 'bucket': bucket,
            'private': private, 'defaultSseB2': encrypted, 'keepAllVersions': keep_all,
            'objectLockEnabled': lock_value.get('isFileLockEnabled') is True,
            'inventoryIssues': issues, 'inventoryPassed': not issues,
            'productionReady': False, 'journalQualified': False, 'resticQualified': False,
            'pending': ['account_mfa_and_no_payment_method', 'account_caps_and_total_version_bytes',
                        'independent_recovery_credentials', 'restic_runtime_key_and_lock_delete_isolation',
                        'synthetic_backup_check_restore_and_history_attack_tests',
                        'journal_conditional_writes_retention_and_policy_enforcement']}


def inventory(key_id, key, bucket):
    basic = base64.b64encode((key_id + ':' + key).encode()).decode()
    auth = request('api.backblazeb2.com', 'b2_authorize_account', 'Basic ' + basic)
    storage, bucket_id = scope(auth, bucket)
    response = request(endpoint(storage['apiUrl'], 'native'), 'b2_list_buckets', auth['authorizationToken'],
                       {'accountId': auth['accountId'], 'bucketId': bucket_id})
    return assess(auth, response, bucket)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bucket', required=True, help='Existing private backup test bucket')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-zA-Z0-9-]{6,63}', args.bucket):
        parser.error('Invalid B2 bucket name')
    if not sys.stdin.isatty():
        parser.error('Run locally in an interactive terminal; never pass credentials in arguments or chat')
    try:
        result = inventory(getpass.getpass('Inventory application key ID (hidden): '),
                           getpass.getpass('Inventory application key (hidden): '), args.bucket)
        print(json.dumps(result, indent=2))
        return 0 if result['inventoryPassed'] else 1
    except PreflightFailure as error:
        report = failure_report(error.code, getattr(error, 'http_status', None), getattr(error, 'operation', None))
    except ssl.SSLError:
        report = failure_report('tls_failed')
    except socket.gaierror:
        report = failure_report('dns_failed')
    except TimeoutError:
        report = failure_report('network_timeout')
    except (OSError, http.client.HTTPException):
        report = failure_report('network_failed')
    except (ValueError, KeyError, TypeError, AttributeError):
        report = failure_report('response_invalid')
    # Never echo provider bodies, exception messages, credentials, tokens or request URLs.
    print(json.dumps(report, indent=2))
    status = ' HTTP ' + str(report['httpStatus']) if 'httpStatus' in report else ''
    print('B2 inventory failed: ' + report['errorCode'] + status + '. ' + ERRORS[report['errorCode']], file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
