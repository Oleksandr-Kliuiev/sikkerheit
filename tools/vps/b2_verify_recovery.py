#!/usr/bin/env python3
"""Verify synthetic historical B2 objects as a real local Restic repository, then recheck live lab."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from b2_restic_probe import PAYLOAD, private_json, environment


def verify(credentials, live_root, history_root, restic):
    live_root, history_root = Path(live_root), Path(history_root)
    original = json.loads((live_root / 'result.json').read_text())
    history = json.loads((history_root / 'result.json').read_text())
    if original.get('basicResticPassed') is not True or history.get('storageHistoryChecksPassed') is not True:
        raise ValueError('Prior synthetic tests must pass')
    snapshots = original['snapshots']
    if len(snapshots) != 2 or not all(re.fullmatch('[a-f0-9]{64}', s) for s in snapshots):
        raise ValueError('Two explicit synthetic snapshot IDs required')
    credential = private_json(Path(credentials))
    env = environment(credential, live_root)
    recovered = history_root / 'recovered-repository'
    if not recovered.is_dir() or recovered.is_symlink():
        raise ValueError('Recovered synthetic repository required')
    result = {'format': 'sikkerheit-b2-restic-history-restore-v1', 'steps': [], 'historyRestorePassed': False,
              'independentRecoveryVerified': False, 'productionDataUsed': False, 'masterKeyUsed': False,
              'resticQualified': False, 'journalQualified': False, 'productionReady': False}
    descriptor = os.open(history_root / 'recovery-check.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w') as output:
        def save():
            output.seek(0)
            json.dump(result, output, indent=2)
            output.write('\n')
            output.truncate()
            output.flush()
        def run(phase, args, *, local=True):
            result['phase'] = phase
            save()
            child_env = {**env, 'RESTIC_REPOSITORY': str(recovered)} if local else env
            completed = subprocess.run([restic, '-o', 's3.region=eu-central-003', '-o', 's3.bucket-lookup=path', *args],
                env=child_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, check=False)
            result['steps'].append({'phase': phase, 'exitCode': completed.returncode})
            save()
            if completed.returncode or len(completed.stdout) > 1024 * 1024:
                raise ValueError('Restic verification failed')
            return completed.stdout
        try:
            run('historical_repository_full_check', ['check', '--read-data'])
            visible = json.loads(run('historical_repository_snapshots', ['snapshots', '--json']))
            if {item['id'] for item in visible} != set(snapshots):
                raise ValueError('Historical snapshot set mismatch')
            for index, snapshot in enumerate(snapshots):
                target = history_root / ('historical-restore-' + str(index + 1))
                if target.exists(): raise ValueError('New restore target required')
                run('historical_restore_' + str(index + 1), ['restore', snapshot, '--target', str(target)])
                path = target / 'fixture.txt'
                expected = PAYLOAD if index == 0 else PAYLOAD + b'second snapshot\n'
                if path.is_symlink() or not path.is_file() or path.read_bytes() != expected:
                    raise ValueError('Historical payload mismatch')
            run('repaired_live_repository_full_check', ['check', '--read-data'], local=False)
            if run('live_locks_after_repair', ['list', 'locks'], local=False).strip():
                raise ValueError('Live locks remain')
            result.update(historyRestorePassed=True, phase='complete', snapshotsRestored=2,
                          restoredPayloadsMatch=True, repairedLiveRepositoryVerified=True)
        except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired):
            result['failed'] = True
        finally:
            save()
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credentials', type=Path, required=True)
    parser.add_argument('--live-root', type=Path, required=True)
    parser.add_argument('--history-root', type=Path, required=True)
    parser.add_argument('--restic', required=True)
    args = parser.parse_args()
    try:
        result = verify(args.credentials, args.live_root, args.history_root, args.restic)
        print(json.dumps(result, indent=2))
        sys.exit(0 if result['historyRestorePassed'] else 1)
    except (ValueError, KeyError, TypeError, OSError):
        print('Recovery check stopped; no raw responses or credentials logged.', file=sys.stderr)
        sys.exit(1)
