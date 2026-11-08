"""Fail closed before backup: B2 identity, history and upload margin; window plans also Free plan and deadline."""
import argparse
from datetime import datetime, timezone, timedelta
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import ssl
import sys

# The VPS units run with -I, which keeps this directory off sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pilot_common import ACCOUNT, B2_ID, B2_BUCKET, PREFIX, is_permanent, permanent_settings_valid, private_json, timestamp
from pilot_b2 import authorize, check_child, request

# Warn long enough before an AWS Free plan ends for one owner to decide and upgrade.
FREE_PLAN_WARN_DAYS = 90
FREE_PLAN_WARN_CREDITS_USD = 25
# Warn at 80 % of a limit: at 3 MB/day that is years before the repository limit.
USAGE_WARN_FRACTION = 0.8
INVENTORY_WARN_REQUESTS = 15


def retry_timeout(operation):
    """Repeat one read-only operation once after a timeout; other failures stay closed."""
    try:
        return operation()
    except TimeoutError:
        return operation()


def account_plan(credential):
    now = datetime.now(timezone.utc)
    day, stamp = now.strftime('%Y%m%d'), now.strftime('%Y%m%dT%H%M%SZ')
    host = 'freetier.us-east-1.api.aws'
    body = b'{}'
    headers = {'content-type': 'application/x-amz-json-1.0', 'host': host, 'x-amz-date': stamp,
               'x-amz-target': 'AWSFreeTierService.GetAccountPlanState'}
    names = ';'.join(sorted(headers))
    canonical = 'POST\n/\n\n' + ''.join(k + ':' + headers[k] + '\n' for k in sorted(headers)) + '\n' + names + '\n' + hashlib.sha256(body).hexdigest()
    scope = day + '/us-east-1/freetier/aws4_request'
    signed = 'AWS4-HMAC-SHA256\n' + stamp + '\n' + scope + '\n' + hashlib.sha256(canonical.encode()).hexdigest()
    def mac(key, value):
        return hmac.new(key, value.encode(), hashlib.sha256).digest()
    key = mac(mac(mac(mac(('AWS4' + credential['SecretAccessKey']).encode(), day), 'us-east-1'), 'freetier'), 'aws4_request')
    headers['authorization'] = 'AWS4-HMAC-SHA256 Credential=' + credential['AccessKeyId'] + '/' + scope + ', SignedHeaders=' + names + ', Signature=' + mac(key, signed).hex()
    connection = http.client.HTTPSConnection(host, timeout=20, context=ssl.create_default_context())
    try:
        connection.request('POST', '/', body, headers)
        response = connection.getresponse()
        data = response.read(65537)
        if response.status != 200 or len(data) > 65536:
            raise ValueError('free_plan_read_failed')
        return json.loads(data)
    finally:
        connection.close()


def usage(credential):
    auth = retry_timeout(lambda: authorize(credential))
    storage = check_child(auth, 'monitor')
    from b2_preflight import endpoint
    host = endpoint(storage['apiUrl'], 'native')
    token = auth['authorizationToken']
    calls = 0
    def read(operation, payload):
        nonlocal calls
        def attempt():
            nonlocal calls
            # Retries count against the same per-watch inventory request budget.
            if calls >= 20:
                raise ValueError('inventory_budget_exceeded')
            calls += 1
            return request(host, operation, token, payload)
        return retry_timeout(attempt)
    buckets = read('b2_list_buckets', {'accountId': auth['accountId']})['buckets']
    if not 1 <= len(buckets) <= 32 or not any(x['bucketId'] == B2_ID and x['bucketName'] == B2_BUCKET for x in buckets):
        raise ValueError('account_inventory_incomplete')
    total = active = versions = 0
    for bucket in buckets:
        # Read-only keys cannot list uploaded part sizes. Any unfinished upload closes the gate.
        unfinished = read('b2_list_unfinished_large_files', {'bucketId': bucket['bucketId'], 'maxFileCount': 1})
        if unfinished.get('files') or unfinished.get('nextFileId'):
            raise ValueError('unfinished_upload_requires_owner_review')
        cursor = None
        seen_cursors = set()
        seen_names = set()
        while True:
            payload = {'bucketId': bucket['bucketId'], 'maxFileCount': 1000}
            if cursor:
                payload.update(startFileName=cursor[0], startFileId=cursor[1])
            page = read('b2_list_file_versions', payload)
            if not isinstance(page.get('files'), list) or len(page['files']) > 1000:
                raise ValueError('invalid_version_inventory')
            for item in page['files']:
                name = item['fileName']
                size = item.get('contentLength', item.get('size'))
                if type(size) is not int or size < 0 or item.get('action') not in ('upload', 'hide', 'start'):
                    raise ValueError('unknown_storage_inventory_item')
                if item['action'] == 'start':
                    raise ValueError('unfinished_upload_requires_owner_review')
                total += size
                versions += 1
                if name not in seen_names and bucket['bucketId'] == B2_ID and name.startswith(PREFIX) and item['action'] == 'upload':
                    active += size
                seen_names.add(name)
            next_name, next_id = page.get('nextFileName'), page.get('nextFileId')
            if not next_name and not next_id:
                break
            cursor = (next_name, next_id)
            if not all(isinstance(x, str) and x for x in cursor) or cursor in seen_cursors:
                raise ValueError('pagination_refused')
            seen_cursors.add(cursor)
    return {'accountBytes': total, 'pilotCurrentBytes': active, 'versions': versions,
            'bucketCount': len(buckets), 'unfinishedUploads': 0, 'requests': calls}


def window_allowed(settings):
    """Original 14-day window, or the owner-approved 70-day extension recorded in the plan."""
    window = timestamp(settings['endsAt']) - timestamp(settings['startsAt'])
    return window == timedelta(days=14) or (
        window == timedelta(days=70) and settings.get('extension', {}).get('approvedBy') == 'owner'
        and timestamp(settings['recoveryUntil']) > timestamp(settings['endsAt']))


def expiry_value(value):
    """Plan expiry as a UTC datetime, or None when AWS omits it or sends something unreadable."""
    if value is None:
        return None
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return datetime.fromtimestamp(value, timezone.utc)
        return timestamp(value)
    except (AttributeError, OSError, OverflowError, TypeError, ValueError):
        return None


def account_plan_report(root, now):
    """Permanent plans: FREE or PAID are both fine and credits are not a gate; only a foreign account is refused."""
    report = {'read': False, 'type': None, 'status': None, 'expiresAt': None, 'daysLeft': None, 'creditsUsd': None}
    try:
        credential = private_json(root / 'backup-credentials/aws-monitor.json')
        state = retry_timeout(lambda: account_plan(credential))
    except Exception as error:
        # An unreadable plan must never stop backups: they go to B2, not to AWS.
        return report, [{'code': 'aws_plan_unreadable', 'errorType': type(error).__name__}]
    if state.get('accountId') != ACCOUNT:
        raise ValueError('aws_account_mismatch')
    credits = state.get('accountPlanRemainingCredits') or {}
    report.update(read=True, type=state.get('accountPlanType'), status=state.get('accountPlanStatus'),
                  creditsUsd=credits.get('amount') if credits.get('unit') == 'USD' else None)
    warnings = []
    expires = expiry_value(state.get('accountPlanExpirationDate'))
    if expires is not None:
        report.update(expiresAt=expires.isoformat(), daysLeft=(expires - now).days)
    if report['type'] == 'FREE':
        if expires is None:
            warnings.append({'code': 'aws_free_plan_expiry_unknown'})
        elif report['daysLeft'] <= FREE_PLAN_WARN_DAYS:
            warnings.append({'code': 'aws_free_plan_ending', 'expiresAt': report['expiresAt'], 'daysLeft': report['daysLeft']})
        if report['creditsUsd'] is not None and report['creditsUsd'] < FREE_PLAN_WARN_CREDITS_USD:
            warnings.append({'code': 'aws_free_plan_credits_low', 'creditsUsd': report['creditsUsd']})
    elif report['type'] != 'PAID':
        warnings.append({'code': 'aws_plan_type_unknown', 'type': report['type']})
    if report['status'] != 'ACTIVE':
        warnings.append({'code': 'aws_plan_not_active', 'status': report['status']})
    return report, warnings


def usage_warnings(inventory, settings):
    warnings = []
    repository, repository_limit = inventory['pilotCurrentBytes'], settings['maxActiveRepositoryBytes']
    used, account_limit = inventory['accountBytes'] + settings['uploadReserveBytes'], settings['maxAccountBytes']
    if repository >= USAGE_WARN_FRACTION * repository_limit:
        warnings.append({'code': 'repository_usage_high', 'bytes': repository, 'limit': repository_limit})
    if used >= USAGE_WARN_FRACTION * account_limit:
        warnings.append({'code': 'account_usage_high', 'bytes': used, 'limit': account_limit})
    if inventory['requests'] >= INVENTORY_WARN_REQUESTS:
        warnings.append({'code': 'inventory_budget_high', 'requests': inventory['requests'], 'versions': inventory['versions']})
    return warnings


def check_permanent(root, settings, now):
    if not permanent_settings_valid(settings):
        raise ValueError('guard_settings_refused')
    account, warnings = account_plan_report(root, now)
    inventory = usage(private_json(root / 'backup-credentials/b2-monitor.json'))
    if (inventory['accountBytes'] + settings['uploadReserveBytes'] > settings['maxAccountBytes']
            or inventory['pilotCurrentBytes'] > settings['maxActiveRepositoryBytes']):
        raise ValueError('backup_capacity_gate_closed')
    warnings.extend(usage_warnings(inventory, settings))
    return {**inventory, 'checkedAt': now.isoformat(), 'permanent': True, 'pilotEndsAt': None, 'accountPlan': account,
            'accountPlanType': account['type'], 'creditsUsd': account['creditsUsd'], 'warnings': warnings,
            'maxActiveRepositoryBytes': settings['maxActiveRepositoryBytes'], 'backupAllowed': True, 'guardImplemented': True}


def check(root):
    root = Path(root)
    settings = private_json(root / 'backup-credentials/pilot-plan.json')
    now = datetime.now(timezone.utc)
    if is_permanent(settings):
        return check_permanent(root, settings, now)
    if not timestamp(settings['startsAt']) <= now < timestamp(settings['endsAt']):
        raise ValueError('pilot_window_closed')
    if (settings['accountId'] != ACCOUNT or settings['backupBucket'] != B2_BUCKET or settings['backupPrefix'] != PREFIX
            or not window_allowed(settings)
            or settings['maxAccountBytes'] != 8_000_000_000 or settings['uploadReserveBytes'] < 256_000_000
            or settings['maxPayloadBytes'] > 64_000_000 or settings['maxActiveRepositoryBytes'] > 128_000_000):
        raise ValueError('guard_settings_refused')
    credential = private_json(root / 'backup-credentials/aws-monitor.json')
    plan_state = retry_timeout(lambda: account_plan(credential))
    if (plan_state.get('accountId') != ACCOUNT or plan_state.get('accountPlanType') != 'FREE'
            or plan_state.get('accountPlanStatus') != 'ACTIVE'
            or plan_state.get('accountPlanRemainingCredits', {}).get('unit') != 'USD'
            or plan_state['accountPlanRemainingCredits']['amount'] < 90
            or timestamp(plan_state['accountPlanExpirationDate']) < timestamp(settings['recoveryUntil'])):
        raise ValueError('free_plan_gate_closed')
    inventory = usage(private_json(root / 'backup-credentials/b2-monitor.json'))
    if (inventory['accountBytes'] + settings['uploadReserveBytes'] > settings['maxAccountBytes']
            or inventory['pilotCurrentBytes'] > settings['maxActiveRepositoryBytes']):
        raise ValueError('backup_capacity_gate_closed')
    return {**inventory, 'checkedAt': now.isoformat(), 'pilotEndsAt': settings['endsAt'],
            'accountPlanType': plan_state['accountPlanType'], 'creditsUsd': plan_state['accountPlanRemainingCredits']['amount'],
            'backupAllowed': True, 'guardImplemented': True}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.root)))
    except Exception as error:
        print(json.dumps({'backupAllowed': False, 'errorType': type(error).__name__,
                          'reason': str(error) if isinstance(error, ValueError) else 'read_failed'}))
        raise SystemExit(1)
