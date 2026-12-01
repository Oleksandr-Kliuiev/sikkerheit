#!/usr/bin/env python3
"""Bounded synthetic Restic test against a fixed B2 lab prefix, never a production repository."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import b2_preflight as b2
import b2_inventory_setup as setup
import b2_restic_lab_setup as lab

PAYLOAD = b'Sikkerheit B2 synthetic fixture; no company or customer data.\n' * 128


def private_json(path):
    if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_size > 4096:
        raise ValueError('Private credential file required')
    return json.loads(path.read_text())


def environment(value, root):
    if (value.get('bucket') != setup.BUCKET or value.get('prefix') != lab.PREFIX
            or value.get('endpoint') != 'https://s3.eu-central-003.backblazeb2.com'):
        raise ValueError('Only the fixed B2 test repository is permitted')
    clean = {k: v for k, v in os.environ.items() if not k.startswith(('RESTIC_', 'AWS_', 'B2_'))}
    return {**clean, 'AWS_ACCESS_KEY_ID': value['keyId'], 'AWS_SECRET_ACCESS_KEY': value['applicationKey'],
            'AWS_DEFAULT_REGION': 'eu-central-003', 'RESTIC_PASSWORD_FILE': str(root / 'password'),
            'RESTIC_REPOSITORY': 's3:https://s3.eu-central-003.backblazeb2.com/' + setup.BUCKET + '/' + lab.PREFIX.rstrip('/'),
            'RESTIC_CACHE_DIR': str(root / 'cache'), 'GOMAXPROCS': '1'}


def probe(credentials, root, restic):
    root = Path(root)
    if root.exists() or root.is_symlink() or any(p.is_symlink() for p in root.parents):
        raise ValueError('Use a new private test root')
    value = private_json(Path(credentials))
    # Validate scope with B2 before any initialization or upload. Never use the owner/master key here.
    basic = base64.b64encode((value['keyId'] + ':' + value['applicationKey']).encode()).decode()
    lab.verify_child(b2.request('api.backblazeb2.com', 'b2_authorize_account', 'Basic ' + basic))
    env = environment(value, root)
    root.mkdir(mode=0o700, parents=True)
    descriptor = os.open(root / 'password', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w') as output:
        output.write(os.urandom(32).hex() + '\n')
    report = {'format': 'sikkerheit-b2-restic-synthetic-v1', 'bucket': setup.BUCKET, 'prefix': lab.PREFIX,
              'fixtureBytes': len(PAYLOAD), 'masterKeyUsed': False, 'productionDataUsed': False,
              'basicResticPassed': False, 'journalQualified': False, 'resticQualified': False,
              'productionReady': False, 'steps': []}
    descriptor = os.open(root / 'result.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w') as output:
        def save():
            output.seek(0)
            json.dump(report, output, indent=2)
            output.write('\n')
            output.truncate()
            output.flush()
        def run(phase, args, payload=None):
            report['phase'] = phase
            save()
            completed = subprocess.run([restic, '--limit-upload', '256', '--limit-download', '256',
                '-o', 's3.region=eu-central-003', '-o', 's3.bucket-lookup=path', *args], env=env,
                input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, check=False)
            report['steps'].append({'phase': phase, 'exitCode': completed.returncode})
            save()
            if completed.returncode or len(completed.stdout) > 1024 * 1024:
                raise ValueError('Restic step failed; inspect only the sanitized phase and exit code')
            return completed.stdout
        def backup(phase, payload):
            data = run(phase, ['backup', '--stdin', '--stdin-filename', 'fixture.txt', '--json',
                               '--tag', 'sikkerheit-b2-synthetic'], payload)
            summaries = [json.loads(line) for line in data.splitlines() if line.strip()]
            snapshot = next(v['snapshot_id'] for v in summaries if v.get('message_type') == 'summary')
            if not re.fullmatch('[0-9a-f]{64}', snapshot):
                raise ValueError('Expected a full snapshot ID')
            return snapshot
        try:
            version = run('version', ['version'])
            if not version.startswith(b'restic 0.19.1 '):
                raise ValueError('This lab is qualified only with Restic 0.19.1')
            run('init', ['init', '--repository-version', '2'])
            first = backup('backup_first', PAYLOAD)
            second = backup('backup_second', PAYLOAD + b'second snapshot\n')
            run('check_all_data', ['check', '--read-data'])
            run('restore_first', ['restore', first, '--target', str(root / 'restore-first')])
            run('restore_second', ['restore', second, '--target', str(root / 'restore-second')])
            for name, expected in [('restore-first', PAYLOAD), ('restore-second', PAYLOAD + b'second snapshot\n')]:
                path = root / name / 'fixture.txt'
                if path.is_symlink() or not path.is_file() or path.read_bytes() != expected:
                    raise ValueError('Synthetic restored content mismatch')
            locks = run('locks_after_operations', ['list', 'locks'])
            if locks.strip():
                raise ValueError('Restic left active locks behind; do not use --no-lock')
            report.update(basicResticPassed=True, phase='complete', snapshots=[first, second],
                          fixtureSha256=hashlib.sha256(PAYLOAD).hexdigest(), locksReleased=True,
                          pending=['version_delete_and_scope_denial_tests', 'overwrite_hide_and_version_recovery',
                                   'independent_recovery', 'real_offsite_backup_restore', 'account_wide_capacity_guard'])
        except (OSError, ValueError, KeyError, StopIteration, subprocess.TimeoutExpired):
            report['failed'] = True
        finally:
            save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credentials', type=Path, required=True)
    parser.add_argument('--work-root', type=Path, required=True)
    parser.add_argument('--restic', required=True)
    args = parser.parse_args()
    try:
        result = probe(args.credentials, args.work_root, args.restic)
        print(json.dumps(result, indent=2))
        return 0 if result['basicResticPassed'] else 1
    except (ValueError, OSError, KeyError, TypeError, AttributeError):
        print('Synthetic probe stopped before a verified result; no raw responses or credentials logged.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
