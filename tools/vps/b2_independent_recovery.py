#!/usr/bin/env python3
"""Owner-local handoff: exact read-only key, pinned B2 download, then network-disabled restore."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import b2_recovery_setup as setup
from b2_recovery_bundle import download, validate
from b2_recovery_offline import verify

ROOT = Path(__file__).resolve().parents[2] / '.dev/b2-20261018'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument('--create-key', action='store_true')
    choice.add_argument('--run', action='store_true', help='Use an already created recovery key; never create another')
    args = parser.parse_args()
    material, target = ROOT / 'independent-material', ROOT / 'independent-recovery'
    print(json.dumps({'plan': setup.plan(), 'material': str(material), 'target': str(target),
                      'cloudOperationsAfterKeyCreation': 'read-only', 'offlineRestoreNetwork': 'disabled',
                      'productionDataUsed': False, 'productionReady': False}, indent=2))
    if not args.create_key and not args.run:
        return 0
    # Finish local preconditions before the owner grants any new access.
    validate(json.loads((material / 'manifest.json').read_text()))
    for name in ('password', 'restic-linux-amd64'):
        path = material / name
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
            raise ValueError('Private material missing')
    if target.exists() or target.is_symlink():
        raise ValueError('Existing recovery attempt; inspect it, never overwrite or retry automatically')
    if args.create_key:
        if (setup.OUTPUT / 'credentials.json').exists():
            raise ValueError('Key already reserved; inspect partial result, do not recreate')
        completed = subprocess.run([sys.executable, '-I', str(Path(setup.__file__)), '--apply'], check=False)
        if completed.returncode:
            return completed.returncode
    downloaded = download(setup.OUTPUT / 'credentials.json', material / 'manifest.json', target)
    if not downloaded['downloadVerified']:
        return 1
    result = verify(material, target)
    print(json.dumps(result, indent=2))
    return 0 if result['independentRecoveryVerified'] else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception:
        print('Stopped. Inspect private recovery results. No raw responses or secrets logged; do not recreate keys automatically.', file=sys.stderr)
        sys.exit(1)
