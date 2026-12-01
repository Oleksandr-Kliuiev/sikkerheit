"""Explicit local CI-controller interruption tests with synthetic SBOM only. Never runs an installed service."""
import argparse
import json
from pathlib import Path
import signal
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import database
from execute import bounded, cleanup, docker_json, execute, owner_record, save_new
import image
from prepare import InvalidTool, require
from pipeline import checked
import reports


def child(args):
    record = image.read(args.image_record)
    execute(record['image'], 'sbom', {'/input': args.input, '/cache': args.cache}, args.work)


def qualify(args):
    require(not args.work.exists(), 'new_fault_qualification_required')
    record = image.read(args.image_record); db = database.read(args.cache, record['image'], record['sourceLockSha256'])
    args.work.mkdir(mode=0o700, parents=True); fixture = args.work/'input'; fixture.mkdir(mode=0o700)
    # Large, public-name synthetic inventory keeps the real scanner active long enough to observe interruption.
    components = [{'type': 'library', 'name': 'lodash', 'version': '4.0.' + str(i),
        'purl': 'pkg:npm/lodash@4.0.' + str(i), 'bom-ref': 'synthetic-' + str(i)} for i in range(30000)]
    (fixture/'sbom.json').write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1, 'components': components}))
    cases = []
    try:
        execute(record['image'], 'sbom', {'/input': fixture, '/cache': args.cache}, args.work/'deadline', timeout=1)
        require(False, 'real_deadline_was_not_exercised')
    except Exception as error:
        require(str(error) == 'timeout', 'unexpected_deadline_failure')
    require(json.loads((args.work/'deadline/cleanup.json').read_text())['ownedContainerAbsent'], 'deadline_cleanup_unproven')
    cases.append({'scenario': 'controller_deadline', 'passed': True})
    for interruption in (signal.SIGTERM, signal.SIGKILL):
        work = args.work/('signal-' + str(interruption.value))
        command = [sys.executable, '-I', str(Path(__file__).resolve()), 'child', '--image-record', str(args.image_record),
            '--cache', str(args.cache), '--input', str(fixture), '--work', str(work)]
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        observed = False; deadline = time.monotonic() + 30
        try:
            while time.monotonic() < deadline and process.poll() is None:
                if (work/'owner.json').is_file():
                    owner = owner_record(work)
                    listing = bounded(['docker', 'container', 'ls', '--no-trunc', '--filter',
                        'label=sikkerheit.security-ci.owner=' + owner['owner'], '--format', '{{.ID}}'], timeout=5, maximum=4096)
                    require(listing['code'] == 0, 'fault_container_observation_failed')
                    ids = listing['stdout'].decode().splitlines()
                    if len(ids) == 1:
                        data = docker_json(['inspect', '--type', 'container', ids[0]])[0]
                        require(data['State']['Running'] is True and data['Name'] == '/' + owner['name']
                            and data['Image'] == owner['imageConfig'], 'observed_owner_mismatch')
                        observed = True; break
                time.sleep(0.05)
            require(observed, 'live_scanner_not_observed')
            process.send_signal(interruption); process.wait(timeout=10)
            require(process.returncode == -interruption.value, 'controller_interruption_unproven')
        finally:
            if process.poll() is None: process.kill(); process.wait(timeout=10)
            if (work/'owner.json').is_file(): save_new(work/'recovery.json', cleanup(work))
        require(json.loads((work/'recovery.json').read_text())['ownedContainerAbsent'], 'recovery_cleanup_unproven')
        cases.append({'scenario': interruption.name, 'liveContainerObserved': True, 'passed': True})
    after = args.work/'after-input'; after.mkdir(mode=0o700)
    purl = 'pkg:nuget/newtonsoft.json@12.0.1'
    (after/'sbom.json').write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
        'components': [{'type': 'library', 'name': 'newtonsoft.json', 'version': '12.0.1', 'purl': purl, 'bom-ref': purl}]}))
    result = execute(record['image'], 'sbom', {'/input': after, '/cache': args.cache}, args.work/'after-execution')
    facts = checked(result, reports.vulnerabilities, '0.76.1', 'sbom', mode='sbom', expected_purls={purl})
    require(facts['coverageComplete'] and any(f['id'] == 'CVE-2024-21907' for f in facts['findings']), 'post_interruption_scan_unproven')
    cases.append({'scenario': 'successful_scan_after_interruption', 'coverageComplete': True, 'passed': True})
    require(db == database.read(args.cache, record['image'], record['sourceLockSha256']), 'fault_test_changed_database')
    save_new(args.work/'proof.json', {'schemaVersion': 'sikkerheit-ci-fault-proof-v1', 'image': record['image'],
        'cases': cases, 'databaseUnchanged': True, 'syntheticInputsOnly': True, 'rawReportsPublished': False})
    print(json.dumps({'passed': len(cases), 'ownedContainersAbsent': True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('mode', choices=('run', 'child'))
    for name in ('image-record', 'cache', 'work'): parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--input', type=Path); args = parser.parse_args()
    if args.mode == 'child': child(args)
    else: qualify(args)


if __name__ == '__main__':
    try: main()
    except Exception as error:
        print(json.dumps({'failed': True, 'errorCode': str(error) if isinstance(error, InvalidTool) else 'ci_fault_qualification_failed'}))
        raise SystemExit(1)
