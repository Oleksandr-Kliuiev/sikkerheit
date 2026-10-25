#!/usr/bin/env python3
"""Synthetic B2 history/scope test. Changes ONLY lab canaries and the disposable Restic config."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import b2_preflight as b2
import b2_restic_lab_setup as lab
from b2_restic_probe import private_json
from b2_lab_s3 import Client, xml, value

HISTORY_CHECKS = ('versionDeletionDenied', 'originalSurvivesOverwriteAndDeleteAttempt', 'currentCanaryHidden',
                  'originalSurvivesHide', 'outsidePrefixWriteDenied', 'currentConfigOverwritten',
                  'currentConfigHidden', 'historicalRepositoryFilesRecovered', 'liveConfigRepaired')


def current_versions(data):
    root = xml(data)
    if value(root, 'IsTruncated') != 'false':
        raise ValueError('The synthetic namespace must fit in one bounded version page')
    versions = [e for e in root.iter() if e.tag.rsplit('}', 1)[-1] == 'Version']
    if len(versions) > 128:
        raise ValueError('Unexpectedly large synthetic namespace')
    result = []
    for item in versions:
        key, version = value(item, 'Key'), value(item, 'VersionId')
        if not key.startswith(lab.PREFIX) or not version or version == 'null':
            raise ValueError('Unexpected version scope')
        if value(item, 'IsLatest') != 'true':
            continue
        relative = key[len(lab.PREFIX):]
        if relative.startswith('locks/'):
            continue
        if re.fullmatch('safety-probe-[a-f0-9]{32}', relative):
            continue  # Disposable canaries from a previous attempt are not Restic repository files.
        if not re.fullmatch(r'config|(?:keys|index|snapshots)/[a-f0-9]{64}|data/[a-f0-9]{2}/[a-f0-9]{64}', relative):
            raise ValueError('Unexpected synthetic repository layout')
        size = int(value(item, 'Size'))
        if not 0 <= size <= 1024 * 1024:
            raise ValueError('Unexpected object size')
        result.append({'key': key, 'relative': relative, 'version': version, 'size': size})
    if not any(item['relative'] == 'config' for item in result) or sum(item['size'] for item in result) > 16 * 1024 * 1024:
        raise ValueError('Missing config or unexpectedly large synthetic repository')
    return result


def write_private(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as target:
        target.write(data)


def probe(credentials, work):
    work = Path(work)
    if work.exists() or work.is_symlink() or any(p.is_symlink() for p in work.parents):
        raise ValueError('New private work directory required')
    credential = private_json(Path(credentials))
    if credential.get('bucket') != lab.setup.BUCKET or credential.get('prefix') != lab.PREFIX or credential.get('endpoint') != 'https://s3.eu-central-003.backblazeb2.com':
        raise ValueError('Unexpected lab scope')
    basic = base64.b64encode((credential['keyId'] + ':' + credential['applicationKey']).encode()).decode()
    lab.verify_child(b2.request('api.backblazeb2.com', 'b2_authorize_account', 'Basic ' + basic))
    client = Client(credential['keyId'], credential['applicationKey'])
    work.mkdir(mode=0o700, parents=True)
    report = {'format': 'sikkerheit-b2-history-synthetic-v1', 'prefix': lab.PREFIX,
              'productionDataUsed': False, 'independentRecoveryVerified': False, 'resticQualified': False,
              'journalQualified': False, 'productionReady': False, 'checks': {}, 'phase': 'version_inventory'}
    config_changed = False
    original_config = None
    config_key = lab.PREFIX + 'config'
    try:
        status, _, data = client.request('GET', query={'versions': '', 'prefix': lab.PREFIX, 'max-keys': '1000'}, maximum=256 * 1024)
        if status != 200:
            raise ValueError('Cannot inventory synthetic versions')
        manifest = current_versions(data)
        report.update(sourceCurrentFiles=len(manifest), sourceCurrentBytes=sum(v['size'] for v in manifest))
        config = next(item for item in manifest if item['relative'] == 'config')
        status, _, original_config = client.request('GET', config_key, {'versionId': config['version']})
        if status != 200 or len(original_config) != config['size']:
            raise ValueError('Cannot read original synthetic config')
        report['phase'] = 'canary_and_scope'
        canary = lab.PREFIX + 'safety-probe-' + uuid.uuid4().hex
        original = b'original synthetic canary\n'
        status, headers, _ = client.request('PUT', canary, body=original)
        report['canaryFirstPutHttpStatus'] = status
        version = headers.get('x-amz-version-id')
        if status != 200 or not version or version == 'null':
            raise ValueError('Synthetic canary was not versioned')
        status, _, _ = client.request('PUT', canary, body=b'conditional replacement\n', headers={'if-none-match': '*'})
        report['checks']['conditionalCreateRejectedDuplicate'] = status == 412
        report['conditionalDuplicateHttpStatus'] = status
        if status >= 400:
            report['conditionalDuplicateResponse'] = client.last_response.copy()
        status, _, _ = client.request('PUT', canary, body=b'overwritten synthetic canary\n')
        if status != 200:
            raise ValueError('Cannot overwrite canary')
        status, _, _ = client.request('DELETE', canary, {'versionId': version})
        report['checks']['versionDeletionDenied'] = status == 403
        report['versionDeleteHttpStatus'] = status
        status, _, content = client.request('GET', canary, {'versionId': version})
        report['checks']['originalSurvivesOverwriteAndDeleteAttempt'] = status == 200 and content == original
        status, _, _ = client.request('DELETE', canary)
        if status != 204:
            raise ValueError('Cannot hide synthetic canary')
        status, _, _ = client.request('GET', canary)
        report['checks']['currentCanaryHidden'] = status == 404
        status, _, content = client.request('GET', canary, {'versionId': version})
        report['checks']['originalSurvivesHide'] = status == 200 and content == original
        outside = 'sikkerheit-denied-lab-probe-' + uuid.uuid4().hex
        status, _, _ = client.request('PUT', outside, body=b'non-sensitive denied-write canary\n')
        report['checks']['outsidePrefixWriteDenied'] = status == 403
        report['outsidePrefixWriteHttpStatus'] = status
        # Fail closed on destructive capability or scope leakage before touching the disposable repository config.
        if not report['checks']['versionDeletionDenied'] or not report['checks']['outsidePrefixWriteDenied']:
            raise ValueError('History or scope protection failed')
        report['phase'] = 'synthetic_config_overwrite_and_hide'
        config_changed = True  # Even a timeout after PUT may have changed the remote current version.
        status, _, _ = client.request('PUT', config_key, body=b'intentionally corrupted synthetic Restic config\n')
        if status != 200:
            raise ValueError('Cannot overwrite synthetic config')
        status, _, data = client.request('GET', config_key)
        report['checks']['currentConfigOverwritten'] = status == 200 and data != original_config
        status, _, _ = client.request('DELETE', config_key)
        if status != 204:
            raise ValueError('Cannot hide synthetic config')
        status, _, _ = client.request('GET', config_key)
        report['checks']['currentConfigHidden'] = status == 404
        report['phase'] = 'recover_pinned_versions_to_new_local_repository'
        for item in manifest:
            status, _, data = client.request('GET', item['key'], {'versionId': item['version']})
            if status != 200 or len(data) != item['size']:
                raise ValueError('Historical version unavailable')
            write_private(work / 'recovered-repository' / item['relative'], data)
        report['checks']['historicalRepositoryFilesRecovered'] = True
        report['phase'] = 'complete'
    except Exception:
        # No provider messages, request headers, raw XML or key material cross this boundary.
        report['failed'] = True
        report['lastResponse'] = client.last_response.copy()
    finally:
        if config_changed and original_config is not None:
            try:
                status, _, _ = client.request('PUT', config_key, body=original_config)
                current_status, _, restored = client.request('GET', config_key)
                report['checks']['liveConfigRepaired'] = status == 200 and current_status == 200 and restored == original_config
            except Exception:
                report['checks']['liveConfigRepaired'] = False
        report['storageHistoryChecksPassed'] = not report.get('failed') and all(report['checks'].get(k) is True for k in HISTORY_CHECKS)
        write_private(work / 'result.json', (json.dumps(report, indent=2) + '\n').encode())
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credentials', type=Path, required=True)
    parser.add_argument('--work-root', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = probe(args.credentials, args.work_root)
        print(json.dumps(result, indent=2))
        sys.exit(0 if result['storageHistoryChecksPassed'] else 1)
    except Exception:
        print('History probe stopped; no raw responses or credentials logged.', file=sys.stderr)
        sys.exit(1)
