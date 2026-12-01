"""Validate a provider-adapter export and wrap it as a scoped assurance snapshot. No provider API is contacted."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import uuid

REFERENCE = re.compile(r'^[A-Za-z0-9_.:-]{1,120}$')


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z', value):
        raise ValueError('UTC timestamp required')
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def normalize(document, organization_id, now=None):
    now = now or datetime.now(timezone.utc)
    if not isinstance(document, dict) or set(document) != {'schemaVersion', 'organizationId', 'provider', 'observedAt', 'complete', 'workloads'} \
            or document['schemaVersion'] != 'backup-evidence-v1' or str(uuid.UUID(document['organizationId'])) != str(uuid.UUID(organization_id)):
        raise ValueError('Invalid organization or export schema')
    if not isinstance(document['provider'], str) or not REFERENCE.fullmatch(document['provider']) \
            or type(document['complete']) is not bool or timestamp(document['observedAt']) > now \
            or not isinstance(document['workloads'], list) or len(document['workloads']) > 2000:
        raise ValueError('Invalid provider metadata')
    fields = {'id', 'lastSuccessAt', 'lastAttemptAt', 'lastAttemptStatus', 'retentionDays', 'immutable', 'lastRestoreTestAt', 'lastRestoreTestResult'}
    seen = set()
    for row in document['workloads']:
        if not isinstance(row, dict) or set(row) != fields or not isinstance(row['id'], str) or not REFERENCE.fullmatch(row['id']) \
                or row['id'].casefold() in seen:
            raise ValueError('Invalid or duplicate workload')
        seen.add(row['id'].casefold())
        for key in ('lastSuccessAt', 'lastAttemptAt', 'lastRestoreTestAt'):
            if row[key] is not None and timestamp(row[key]) > timestamp(document['observedAt']):
                raise ValueError('Fact is newer than its source snapshot')
        if row['lastAttemptStatus'] not in ('success', 'failed', 'running', 'unknown') \
                or row['lastRestoreTestResult'] not in ('success', 'failed', 'unknown') \
                or row['immutable'] is not None and type(row['immutable']) is not bool \
                or row['retentionDays'] is not None and (type(row['retentionDays']) is not int or not 0 <= row['retentionDays'] <= 36500):
            raise ValueError('Invalid backup fact')
    backup = {k: document[k] for k in ('provider', 'observedAt', 'complete', 'workloads')}
    digest = hashlib.sha256(json.dumps(backup, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'schemaVersion': 'assurance-v1', 'organizationId': str(uuid.UUID(organization_id)), 'revision': digest,
            'collectedAt': now.isoformat(timespec='microseconds').replace('+00:00', 'Z'), 'backup': backup, 'mail': None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--organization-id', required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.input.is_symlink() or args.input.stat().st_size > 8 * 1024 * 1024:
        raise ValueError('Unsafe or oversized input')
    result = normalize(json.loads(args.input.read_text(encoding='utf-8')), args.organization_id)
    if args.output is None:
        print(json.dumps({'mode': 'offline_validation', 'workloads': len(result['backup']['workloads']),
                          'complete': result['backup']['complete']}))
        return
    descriptor = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(descriptor, 'w') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'mode': 'draft_saved', 'workloads': len(result['backup']['workloads'])}))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError) as error:
        raise SystemExit('backup_import_failed: ' + type(error).__name__)
