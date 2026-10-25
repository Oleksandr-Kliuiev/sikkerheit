#!/usr/bin/env python3
"""Fail-closed offline qualification gate. Does not publish, sign, or replace SP-04/SP-05 approval."""
import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'windows-lab'))
from verify_soak import verify  # noqa: E402
from verify_soak_replay import verify as replay  # noqa: E402


def qualify(root):
    def read(name):
        return json.loads((root/name).read_text(encoding='utf-8-sig'))
    release, plan = read('release.json'), read('plan.json')
    lines = (root/'samples.jsonl').read_text(encoding='utf-8-sig').splitlines()
    soak = verify(plan, lines)
    if not soak['passed']:
        raise ValueError('Seven-day evidence is incomplete or failed')
    if plan['unsignedLabOnly'] or release['sha256'] != plan['msiSha256']:
        raise ValueError('The tested MSI must be the exact signed release candidate')
    if release['architecture'].lower() != plan['architecture'].lower().replace('amd64', 'x64'):
        raise ValueError('Native qualification architecture mismatch')
    lifecycle = read('lifecycle.json')
    if not lifecycle['passed'] or not lifecycle['cleanup']:
        raise ValueError('MSI lifecycle incomplete')
    if {s['action'] for s in lifecycle['stages']} != {'install', 'upgrade', 'downgrade', 'failed-upgrade-rollback', 'uninstall', 'unsigned-rmm-refusal'}:
        raise ValueError('MSI lifecycle scenarios missing')
    # Lifecycle proof must bind the artifact, not only a successful test of an older candidate.
    if lifecycle['baseMsiSha256'] != release['sha256']:
        raise ValueError('MSI lifecycle artifact mismatch')
    assembly = ET.parse(root/'native-tests.xml').getroot().find('assembly')
    if assembly is None or int(assembly.get('total', '0')) < 159 or assembly.get('total') != assembly.get('passed') or any(int(assembly.get(k, '0')) for k in ('failed', 'skipped', 'errors')):
        raise ValueError('Native Windows tests incomplete')
    environment = assembly.get('environment', '')
    expected_arm = release['architecture'] == 'arm64'
    if '64-bit' not in environment or ('(ARM)' in environment) != expected_arm:
        raise ValueError('Test process architecture does not match the candidate')
    receipt = replay(lines, read('server-receipts.json'), read('after-replay.json'))
    return dict(passed=True, architecture=release['architecture'], sha256=release['sha256'],
                sourceCommit=release['sourceCommit'], replay=receipt,
                status='technical_evidence_complete_requires_owner_SP04_SP05_and_ring_approval')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    try:
        result = qualify(args.directory)
    except (ValueError, KeyError, TypeError, OSError, ET.ParseError) as error:
        result = dict(passed=False, error=str(error))
    (args.directory/'qualification.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['passed'] else 1)
