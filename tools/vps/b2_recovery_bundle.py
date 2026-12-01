#!/usr/bin/env python3
"""Bounded synthetic recovery manifest/export and read-only download; no cloud mutations."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import b2_preflight as b2
import b2_restic_lab_setup as writer
import b2_recovery_setup as reader
from b2_restic_probe import private_json
from b2_history_probe import current_versions, write_private
from b2_lab_s3 import Client, xml, value

LAYOUT = r'config|(?:keys|index|snapshots)/[a-f0-9]{64}|data/[a-f0-9]{2}/[a-f0-9]{64}'


def validate(manifest):
    if (manifest.get('format') != 'sikkerheit-synthetic-recovery-v1'
            or manifest.get('bucket') != reader.setup.BUCKET or manifest.get('prefix') != reader.PREFIX):
        raise ValueError('Only the synthetic recovery manifest is accepted')
    files, snapshots = manifest['files'], manifest['snapshots']
    if not isinstance(files, list) or not 1 <= len(files) <= 128:
        raise ValueError('Bounded file list required')
    seen = set()
    for item in files:
        relative = item['relative']
        if (not re.fullmatch(LAYOUT, relative) or relative in seen
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,512}', item['version'])
                or type(item['size']) is not int or not 0 <= item['size'] <= 1024 * 1024
                or not re.fullmatch('[a-f0-9]{64}', item['sha256'])):
            raise ValueError('Unsafe repository manifest')
        seen.add(relative)
    if ('config' not in seen or sum(i['size'] for i in files) > 16 * 1024 * 1024
            or not isinstance(snapshots, list) or len(snapshots) != 2 or len(set(snapshots)) != 2
            or not all(re.fullmatch('[a-f0-9]{64}', s) for s in snapshots)
            or {p.split('/')[1] for p in seen if p.startswith('snapshots/')} != set(snapshots)):
        raise ValueError('Incomplete synthetic repository')
    return manifest


def client_for(credentials, recovery):
    credential = private_json(Path(credentials))
    if (credential.get('bucket') != reader.setup.BUCKET or credential.get('prefix') != reader.PREFIX
            or credential.get('endpoint') != 'https://s3.eu-central-003.backblazeb2.com'):
        raise ValueError('Unexpected credential scope')
    basic = base64.b64encode((credential['keyId'] + ':' + credential['applicationKey']).encode()).decode()
    auth = b2.request('api.backblazeb2.com', 'b2_authorize_account', 'Basic ' + basic)
    (reader if recovery else writer).verify_child(auth)
    return Client(credential['keyId'], credential['applicationKey'])


def export(credentials, live_root, history_root, output):
    output = Path(output)
    if output.exists() or output.is_symlink() or any(p.is_symlink() for p in output.parents):
        raise ValueError('New manifest destination required')
    original = json.loads((Path(live_root) / 'result.json').read_text())
    history = json.loads((Path(history_root) / 'result.json').read_text())
    if original.get('basicResticPassed') is not True or history.get('storageHistoryChecksPassed') is not True:
        raise ValueError('Prior tests must pass')
    client = client_for(credentials, False)
    status, _, data = client.request('GET', query={'versions': '', 'prefix': reader.PREFIX, 'max-keys': '1000'}, maximum=256 * 1024)
    if status != 200:
        raise ValueError('Version inventory unavailable')
    files = current_versions(data)
    # Pin the pre-attack config from history, not just the repaired current version.
    recovered = Path(history_root) / 'recovered-repository' / 'config'
    if recovered.is_symlink() or not recovered.is_file() or recovered.stat().st_size > 1024 * 1024:
        raise ValueError('Historical synthetic config required')
    digest = hashlib.sha256(recovered.read_bytes()).hexdigest()
    old = [e for e in xml(data).iter() if e.tag.rsplit('}', 1)[-1] == 'Version'
           and value(e, 'Key') == reader.PREFIX + 'config' and value(e, 'IsLatest') == 'false']
    if len(old) > 16:
        raise ValueError('Unexpected config version count')
    config = next(f for f in files if f['relative'] == 'config')
    for candidate in old:
        version = value(candidate, 'VersionId')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,512}', version):
            raise ValueError('Unsafe version identifier')
        status, _, content = client.request('GET', reader.PREFIX + 'config', {'versionId': version})
        if status == 200 and hashlib.sha256(content).hexdigest() == digest:
            config.update(version=version, size=len(content))
            break
    else:
        raise ValueError('Original historical config not found')
    manifest = {'format': 'sikkerheit-synthetic-recovery-v1', 'bucket': reader.setup.BUCKET,
                'prefix': reader.PREFIX, 'snapshots': original['snapshots'], 'files': []}
    for item in files:
        status, _, content = client.request('GET', reader.PREFIX + item['relative'], {'versionId': item['version']})
        if status != 200 or len(content) != item['size']:
            raise ValueError('Pinned version unavailable')
        manifest['files'].append({k: item[k] for k in ('relative', 'version', 'size')} | {'sha256': hashlib.sha256(content).hexdigest()})
    validate(manifest)
    write_private(output, (json.dumps(manifest, indent=2) + '\n').encode())
    return {'manifestExported': True, 'historicalConfigPinned': True, 'files': len(files), 'cloudWrites': False}


def download(credentials, manifest_path, target):
    path, target = Path(manifest_path), Path(target)
    if path.is_symlink() or path.stat().st_size > 128 * 1024:
        raise ValueError('Bounded regular manifest required')
    manifest = validate(json.loads(path.read_text()))
    if target.exists() or target.is_symlink() or any(p.is_symlink() for p in target.parents):
        raise ValueError('New recovery directory required')
    client = client_for(credentials, True)  # Writer/master credentials fail before downloads.
    target.mkdir(mode=0o700, parents=True)
    report = {'downloadVerified': False, 'independentRecoveryVerified': False, 'productionReady': False,
              'resticQualified': False, 'journalQualified': False, 'cloudWrites': False, 'recoveryReadOnlyKeyVerified': True, 'filesDownloaded': 0}
    try:
        for item in manifest['files']:
            status, _, data = client.request('GET', reader.PREFIX + item['relative'], {'versionId': item['version']})
            if status != 200 or len(data) != item['size'] or hashlib.sha256(data).hexdigest() != item['sha256']:
                raise ValueError('Pinned version integrity mismatch')
            write_private(target / 'repository' / item['relative'], data)
            report['filesDownloaded'] += 1
        report['downloadVerified'] = True
    finally:
        write_private(target / 'download-result.json', (json.dumps(report, indent=2) + '\n').encode())
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    exp = commands.add_parser('export')
    exp.add_argument('--live-root', required=True)
    exp.add_argument('--history-root', required=True)
    exp.add_argument('--output', required=True)
    down = commands.add_parser('download')
    down.add_argument('--manifest', required=True)
    down.add_argument('--target', required=True)
    for sub in (exp, down): sub.add_argument('--credentials', required=True)
    args = parser.parse_args()
    try:
        result = (export(args.credentials, args.live_root, args.history_root, args.output) if args.command == 'export'
                  else download(args.credentials, args.manifest, args.target))
        print(json.dumps(result))
    except Exception:
        print('Recovery preparation stopped. No secrets or provider responses logged; inspect private results. No automatic retry.', file=sys.stderr)
        sys.exit(1)
