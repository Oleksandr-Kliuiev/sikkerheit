#!/usr/bin/env python3
"""Real Restic on Mac using a fixed existing Docker image, no network and no VPS access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from b2_recovery_bundle import validate
from b2_history_probe import write_private
from b2_restic_probe import PAYLOAD

RESTIC_SHA256 = '20d4142678d0d95ec11a4759def1b73fd9190abc9ca19e4b62d067c0b387e639'
IMAGE = 'sha256:23ee89808f24b1607acd9600f11e720357c8508c1c46c43f9297c76f40378b22'


def verify(material, target, docker='/usr/local/bin/docker'):
    material, target = Path(material).absolute(), Path(target).absolute()
    for path in (material, target):
        if path.is_symlink() or any(p.is_symlink() for p in path.parents):
            raise ValueError('Symlinks are not allowed')
    for name in ('password', 'restic-linux-amd64'):
        path = material / name
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077 or path.stat().st_uid != os.getuid():
            raise ValueError('Private recovery material required')
    binary = material / 'restic-linux-amd64'
    if binary.stat().st_size > 64 * 1024 * 1024 or hashlib.sha256(binary.read_bytes()).hexdigest() != RESTIC_SHA256:
        raise ValueError('Pinned Restic binary checksum mismatch')
    manifest = validate(json.loads((material / 'manifest.json').read_text()))
    downloaded = json.loads((target / 'download-result.json').read_text())
    if downloaded.get('downloadVerified') is not True or (target / 'offline-result.json').exists():
        raise ValueError('Verified download and new result required')
    repository = target / 'repository'
    for item in manifest['files']:
        path = repository / item['relative']
        if (any(p.is_symlink() for p in path.parents) or path.is_symlink() or not path.is_file()
                or path.stat().st_size != item['size'] or hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']):
            raise ValueError('Local repository differs from manifest')
    work = target / 'offline-work'
    work.mkdir(mode=0o700)  # Never reuse restore targets.
    result = {'offlineResticPassed': False, 'independentRecoveryVerified': False, 'networkDisabled': True,
              'vpsUsedDuringRestore': False, 'productionReady': False, 'resticQualified': False,
              'journalQualified': False, 'steps': []}
    command = [docker, 'run', '--rm', '--pull=never', '--platform=linux/amd64', '--network=none',
               '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory=256m', '--cpus=1',
               '--user', str(os.getuid()) + ':' + str(os.getgid()), '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m',
               '--mount', 'type=bind,src=' + str(material) + ',dst=/material,readonly',
               '--mount', 'type=bind,src=' + str(repository) + ',dst=/repo',
               '--mount', 'type=bind,src=' + str(work) + ',dst=/work',
               '-e', 'RESTIC_PASSWORD_FILE=/material/password', '-e', 'RESTIC_REPOSITORY=/repo',
               '-e', 'RESTIC_CACHE_DIR=/work/cache', '-e', 'GOMAXPROCS=1',
               '--entrypoint=/material/restic-linux-amd64', IMAGE]
    def run(phase, args):
        completed = subprocess.run([*command, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   timeout=120, check=False)
        result['steps'].append({'phase': phase, 'exitCode': completed.returncode})
        if completed.returncode or len(completed.stdout) > 1024 * 1024:
            raise ValueError('Offline Restic failed')
        return completed.stdout
    try:
        if not run('version', ['version']).startswith(b'restic 0.19.1 '):
            raise ValueError('Unexpected Restic version')
        run('check_all_data', ['check', '--read-data'])
        snapshots = json.loads(run('snapshots', ['snapshots', '--json']))
        if {s['id'] for s in snapshots} != set(manifest['snapshots']):
            raise ValueError('Snapshot set mismatch')
        for index, snapshot in enumerate(manifest['snapshots']):
            run('restore_' + str(index + 1), ['restore', snapshot, '--target', '/work/restore-' + str(index + 1)])
            path = work / ('restore-' + str(index + 1)) / 'fixture.txt'
            expected = PAYLOAD + (b'second snapshot\n' if index else b'')
            if path.is_symlink() or path.read_bytes() != expected:
                raise ValueError('Restored payload mismatch')
        run('locks_after_restore', ['list', 'locks'])
        if list((repository / 'locks').glob('*')):
            raise ValueError('Local repository locks remain')
        result.update(offlineResticPassed=True, independentRecoveryVerified=downloaded.get('recoveryReadOnlyKeyVerified') is True,
                      snapshotsRestored=2)
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired):
        result['failed'] = True
    finally:
        write_private(target / 'offline-result.json', (json.dumps(result, indent=2) + '\n').encode())
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--material', required=True)
    parser.add_argument('--target', required=True)
    args = parser.parse_args()
    try:
        result = verify(args.material, args.target)
        print(json.dumps(result))
        sys.exit(0 if result['offlineResticPassed'] else 1)
    except Exception:
        print('Offline recovery stopped. No secrets or raw output logged.', file=sys.stderr)
        sys.exit(1)
