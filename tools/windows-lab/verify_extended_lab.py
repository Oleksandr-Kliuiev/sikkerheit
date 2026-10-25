#!/usr/bin/env python3
"""Verify downloaded ARM64 resilience evidence, including ZIP and every original file hash."""
import argparse
import hashlib
import json
import shutil
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path, PurePosixPath


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def verify(archive, expected_sha, destination, expected_tests):
    archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert archive_sha == expected_sha, 'Archive hash mismatch'
    if destination.exists():
        raise ValueError('Use a fresh evidence destination; existing files are never overwritten')
    destination.mkdir(parents=True)
    with zipfile.ZipFile(archive) as zipped:
        seen = set()
        for entry in zipped.infolist():
            # .NET Framework on Windows can use backslashes for ZIP entry names.
            name = PurePosixPath(entry.filename.replace('\\', '/'))
            assert not name.is_absolute() and '..' not in name.parts and ':' not in str(name)
            assert str(name) not in seen, 'Duplicate archive entry'
            seen.add(str(name))
            target = destination.joinpath(*name.parts)
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zipped.open(entry) as source, target.open('xb') as output:
                    shutil.copyfileobj(source, output)
    hashes = read(destination / 'evidence-hashes.json')
    for name, digest in hashes.items():
        assert hashlib.sha256((destination / name).read_bytes()).hexdigest() == digest, name
    probes = read(destination / 'network-probes.json')
    assert probes['passed'] and len(probes['cases']) == 15 and all(c['passed'] for c in probes['cases'])
    xml = ET.parse(next(destination.glob('NativeTests-*/native-tests.xml')))
    assembly = xml.getroot().find('assembly')
    assert assembly is not None
    assert int(assembly.get('total')) == int(assembly.get('passed')) == expected_tests
    assert assembly.get('failed') == assembly.get('skipped') == '0'
    assert int(assembly.get('errors', '0')) == 0
    results = [read(path) for path in destination.glob('*/result.json')]
    power = sorted((x for x in results if x['scenario'] == 'AfterPower'), key=lambda x: x['startedAt'])
    assert len(power) == 2 and all(x['passed'] and x['queueBytesAndOrderPreserved'] for x in power)
    assert power[0]['before']['boot'] != power[0]['after']['boot']
    assert power[1]['before']['boot'] == power[1]['after']['boot']
    assert power[1]['before']['pid'] == power[1]['after']['pid']
    ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
    power_events = read(destination / 'power-evidence.json')
    sleep = []
    for event in power_events['events']:
        if event['id'] == 42:
            sleep.append({data.get('Name'): data.text for data in
                          ET.fromstring(event['xml']).findall('.//e:EventData/e:Data', ns)})
    assert len(sleep) == 1 and sleep[0].get('TargetState') == '5', sleep
    final = [x for x in results if x['scenario'] == 'FinalState']
    assert len(final) == 1 and final[0]['passed'] and all(final[0]['checks'].values())
    last = sorted((x for x in results if x['scenario'] == 'Inspect'), key=lambda x: x['startedAt'])[-1]
    assert last['snapshot']['state']['state'] == 'Active' and last['snapshot']['batches'] == []
    task_cleanup = read(destination / 'task-cleanup.json')
    assert task_cleanup['extendedTaskCount'] == 0 and task_cleanup['sshTaskState'] == 'Running'
    return dict(passed=True, archiveSha256=archive_sha, verifiedFileHashes=len(hashes), nativeTests=expected_tests,
                networkProbes=15, rebootQueuePreserved=True, s4QueueAndProcessPreserved=True,
                s4EventData=sleep, automaticWakeObserved=power_events['automaticFusionWakeObserved'],
                finalCleanupChecks=len(final[0]['checks']),
                historicalFixtureFailures=len([x for x in results if not x['passed']]))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--destination', type=Path, required=True)
    parser.add_argument('--expected-tests', type=int, required=True)
    args = parser.parse_args()
    summary = verify(args.archive, args.sha256, args.destination, args.expected_tests)
    (args.destination.parent / 'verification.json').write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary))
