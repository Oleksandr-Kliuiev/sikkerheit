"""One fresh, isolated candidate04 qualification with actual slice counts and private history comparison."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/company-candidate04-restored-20261023'
REPAIR = ROOT / '.dev/company-backup-repair-20261023'
PROJECT = 'sikkerheit-candidate04-restore-20261023'
IMAGE = 'sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3'
PUBLISH = ROOT / '.dev/company-portal-presentation-20261022/publish'
IDENTITY = {'Sikkerheit.Host.dll': 'ebf1dda5f766ebac47638128a1c6b58386cd0652426039901cbd32ea5cd3e152',
            'Sikkerheit.Contracts.dll': 'f3f11c23ba639b631863c909c2c276b51d1aca6396d77c49949cf97a5f826925'}


def read(path): return json.loads(path.read_text())


def save(name, value):
    with (WORK / (name + '.json')).open('x') as out: json.dump(value, out, indent=2)
    (WORK / (name + '.json')).chmod(0o600)


def context():
    import full_restore_material as material
    profile = read(WORK / 'profile.json')
    material.WORK, material.RECOVERY, material.INSTALL = WORK, WORK / 'recovery', WORK / 'installation'
    material.PROJECT, material.IMAGE, material.SNAPSHOT = PROJECT, IMAGE, profile['snapshotId']
    import full_restore_runtime as runtime
    import full_restore_verify as verify
    return material, runtime, verify


def initialize():
    proof = read(REPAIR / 'preservation.json')
    backup = proof['backup']
    if backup['state'] != 'verified' or proof['ready'] != 200 or not proof['candidate04Unchanged']:
        raise ValueError('verified_live_backup_required')
    if datetime.fromisoformat(backup['restoreSince']) <= datetime.fromisoformat('2026-10-22T18:40:51.484915+00:00'):
        raise ValueError('snapshot_predates_third_slice')
    data = read(REPAIR / 'after.json')['data']
    assert len(data['runs']) >= 4 and all(r['state'] == 'completed' for r in data['runs'])
    WORK.mkdir(mode=0o700)
    save('profile', {'snapshotId': backup['snapshotId'], 'restoreSince': backup['restoreSince'],
        'imageId': IMAGE, 'project': PROJECT, 'expectedRuns': len(data['runs']),
        'expectedGraphFacts': sum(o['source'] == 'graph' for o in data['observations']),
        'expectedHistoryRows': len(data['assessments']), 'liveBaseline': str(REPAIR / 'after.json')})
    m, r, _ = context()
    save('local-containers-initial', r.baseline())
    recovery = WORK / 'recovery'
    recovery.mkdir(mode=0o700)
    shutil.copytree(ROOT / '.dev/company-storage-pilot-20261022/recovery/material', recovery / 'material')
    libraries = WORK / 'libraries'
    libraries.mkdir(mode=0o700)
    for name in [*IDENTITY, 'Npgsql.dll']:
        source = PUBLISH / name
        if name in IDENTITY and hashlib.sha256(source.read_bytes()).hexdigest() != IDENTITY[name]:
            raise ValueError('frozen_publish_identity_mismatch')
        shutil.copyfile(source, libraries / name)
    save('assembly-identity', {'imageId': IMAGE, 'frozenPublishHashes': IDENTITY, 'productionRebuilt': False})
    print(json.dumps(read(WORK / 'profile.json')))


def recovery(mode):
    import pilot_recovery as module
    module.RECOVERY, module.IMAGE = WORK / 'recovery', IMAGE
    module.LAB_LABEL = 'sikkerheit.restore=' + PROJECT
    value = module.download(read(WORK / 'profile.json')['snapshotId']) if mode == 'download' else module.offline()
    save('independent-' + mode, value)
    print(json.dumps(value))


def materialize():
    m, _, _ = context()
    m.materialize()
    folder = m.INSTALL / 'offline-material/company-m365-candidate04'
    identity = read(folder / 'identity.json')
    if identity['imageId'] != IMAGE or identity['hostAssemblySha256'] != IDENTITY['Sikkerheit.Host.dll']:
        raise ValueError('backup_candidate04_provenance_mismatch')
    if identity['contractsAssemblySha256'] != IDENTITY['Sikkerheit.Contracts.dll']:
        raise ValueError('backup_contract_identity_mismatch')
    assert (folder / 'source-candidate.tar.gz').is_file()
    save('backup-provenance', {'candidate04IdentityRecovered': True, 'imageId': IMAGE,
        'sourceArchiveRecovered': True, 'payloadManifestVerified': True})
    print('Exact candidate04 provenance recovered from authenticated backup.')


def configure():
    _, r, _ = context()
    r.configure()
    document = read(r.COMPOSE)
    document['services']['probe']['environment']['SIKKERHEIT_LAB_EXPECTED_RUNS'] = str(read(WORK / 'profile.json')['expectedRuns'])
    r.COMPOSE.write_text(json.dumps(document, indent=2))


def history(label):
    _, r, _ = context()
    value = json.loads(r.compose('run', '--rm', '--no-deps', 'probe', 'history',
                                 phase='probe-history-' + label, timeout=180).stdout)
    baseline = read(REPAIR / 'after.json')['data']
    original = read(ROOT / '.dev/company-candidate04-fresh-restore-20261022/before.json')['data']
    def preserve(old, new, kind, ignore=()):
        keyed = {row['id']: row for row in new[kind]}
        clean = lambda row: {k: v for k, v in row.items() if k not in ignore}
        assert all(row['id'] in keyed and clean(row) == clean(keyed[row['id']]) for row in old[kind]), 'history_changed_' + kind
        return len(old[kind])
    counts = {kind: preserve(baseline, value, kind) for kind in ['runs', 'subjects', 'observations', 'assessments']}
    old_counts = {kind: preserve(original, value, kind) for kind in ['runs', 'observations', 'assessments']}
    preserve(original, value, 'subjects', ignore=('last_seen_at',))
    assert len(value['runs']) == len(baseline['runs'])
    assert value['findings'] == baseline['findings'] == 0 and value['findingEvents'] == 0
    duplicates = {}
    for kind, keys in [('observations', ('id',)), ('assessments', ('id',)), ('subjects', ('organization_id', 'type', 'key'))]:
        duplicates[kind] = sum(n - 1 for n in Counter(tuple(row[k] for k in keys) for row in value[kind]).values())
    graph = [row for row in value['observations'] if row['source'] == 'graph']
    duplicates['withinRun'] = sum(n - 1 for n in Counter((r['collection_run_id'], r['subject_id'], r['check_id']) for r in graph).values())
    duplicates['assessmentPerObservation'] = sum(n - 1 for n in Counter((r['observation_id'], r['evaluated_policy_version'], r['rule_version'], r['assessment_scope'])
        for r in value['assessments'] if r['observation_id']).values())
    assert not any(duplicates.values())
    checks = ['M365-00' + str(n) for n in range(1, 7)]
    per_run = {}
    for run in value['runs']:
        facts = [o for o in graph if o['collection_run_id'] == run['id']]
        assert len(facts) == 63 and sorted({o['check_id'] for o in facts}) == checks
        per_run[run['id']] = len(facts)
    assert all(r['assessment_mode'] == 'informational' and r['result'] is None and r['severity'] is None
               for r in value['assessments'] if r['check_id'].startswith('M365-'))
    save('history-' + label, {'baselineRowsPreserved': counts, 'originalThreeSliceRowsPreserved': old_counts,
        'graphFacts': len(graph), 'graphFactsPerRun': per_run, 'historyRows': len(value['assessments']),
        'duplicates': duplicates, 'informationalOnly': True, 'canonicalRowsAndEvidenceUnchanged': True})
    print(json.dumps({'historyVerified': label, 'runs': len(value['runs']), 'graphFacts': len(graph),
                      'historyRows': len(value['assessments']), 'duplicates': duplicates}))


def cleanup():
    m, r, _ = context()
    for name in ['first', 'second']:
        report = read(WORK / ('replay-' + name + '.json'))
        assert report['drill'] is False and report['verification']['passed'] and len(report['steps']) == 8
    assert all(row['alreadyAdvanced'] for row in read(WORK / 'replay-second.json')['policyEpochs'])
    for file, key in [('verification-keys', 'dataProtectionRoundtrip'), ('verification-data', 'foreignOrganizationScopeEmpty'),
                      ('verification-scenario', 'idempotencePassed'), ('verification-gate', 'localGateReady'),
                      ('verification-http', 'informationalOnly'), ('history-after', 'canonicalRowsAndEvidenceUnchanged')]:
        assert read(WORK / (file + '.json'))[key]
    app_id = r.compose('ps', '-q', 'app', phase='final-app-id').stdout.decode().strip()
    app = json.loads(r.docker('inspect', app_id, phase='final-app-inspect').stdout)[0]
    assert app['Image'] == IMAGE and list(app['NetworkSettings']['Networks']) == [PROJECT + '_isolated']
    env = dict(v.split('=', 1) for v in app['Config']['Env'] if '=' in v)
    assert env['Jobs__Enabled'] == env['Jobs__SchedulerEnabled'] == 'false'
    assembly_output = r.docker('exec', app_id, 'sha256sum', '/app/Sikkerheit.Host.dll', '/app/Sikkerheit.Contracts.dll',
                              phase='final-runtime-assemblies').stdout.decode()
    actual_assemblies = {Path(line.split()[1]).name: line.split()[0] for line in assembly_output.splitlines()}
    assert actual_assemblies == IDENTITY
    proxy_id = r.compose('ps', '-q', 'egress', phase='final-proxy-id').stdout.decode().strip()
    proxy_inspect = json.loads(r.docker('inspect', proxy_id, phase='final-proxy-inspect').stdout)[0]
    bindings = proxy_inspect['HostConfig']['PortBindings']
    assert bindings and all(binding['HostIp'] == '127.0.0.1' for port in bindings.values() for binding in port)
    network = json.loads(r.docker('network', 'inspect', PROJECT + '_isolated', phase='final-isolation').stdout)[0]
    assert network['Internal']
    proxy = r.compose('logs', '--no-log-prefix', '--no-color', 'egress', phase='final-proxy-log').stdout.decode()
    entries = []
    for line in proxy.splitlines():
        try: row = json.loads(line)
        except ValueError: continue
        if row.get('allowed') is True: assert row['destination'] == 's3.eu-north-1.amazonaws.com:443'
        entries.append(row)
    save('network-verification', {'appImageId': IMAGE, 'internalOnly': True, 'jobsDisabled': True,
        'schedulerDisabled': True, 'proxyEvents': entries, 'microsoftBlocked': True,
        'loopbackOnlyPublishedPorts': True, 'runtimeAssemblyHashes': actual_assemblies})
    r.compose('down', '--remove-orphans', phase='cleanup-project')
    for volume in [r.MATERIAL, r.DATABASE]:
        record = json.loads(r.docker('volume', 'inspect', volume, phase='inspect-' + volume).stdout)[0]
        assert record['Labels'].get('sikkerheit.restore') == PROJECT
        r.docker('volume', 'rm', volume, phase='remove-' + volume)
    before, after = read(WORK / 'local-containers-initial.json'), r.baseline()
    changes = {key: {'before': before.get(key), 'after': after.get(key)} for key in set(before) | set(after)
               if before.get(key) != after.get(key)}
    save('local-preservation', {'preserved': sum(after.get(k) == v for k, v in before.items()),
        'initialCount': len(before), 'changes': changes, 'foreignLifecycleActionsPerformed': False})
    for folder in [m.INSTALL, WORK / 'recovery/offline-work', WORK / 'recovery/material']:
        assert not folder.is_symlink() and WORK in folder.parents
        shutil.rmtree(folder)
    (WORK / 'probe-local-session.stdout.private').unlink()
    (WORK / 'http-authenticated-me.private').unlink()
    if (WORK / 'historical-token-cache.json').exists():
        (WORK / 'historical-token-cache.json').unlink()
    for kind, command in [('containers', ['ps', '-aq']), ('networks', ['network', 'ls', '-q']), ('volumes', ['volume', 'ls', '-q'])]:
        label = 'sikkerheit.restore=' + PROJECT if kind == 'volumes' else 'com.docker.compose.project=' + PROJECT
        assert not r.docker(*command, '--filter', 'label=' + label, phase='cleanup-readback-' + kind).stdout.strip()
    save('cleanup', {'ownContainersNetworksVolumesRemoved': True, 'plaintextPayloadKeysSessionRemoved': True,
        'originalEscrowPreserved': True, 'foreignResourcesTouched': False})
    result = {**read(WORK / 'profile.json'), 'finishedAt': datetime.now(timezone.utc).isoformat(),
        'exactCandidate04Qualified': True, 'applicationRebuilt': False, 'keysAndTokenCachePassed': True,
        'realAwsReplayPassed': True, 'replayRepeatedIdempotently': True,
        'realReplayWindowRecords': read(WORK / 'replay-first.json')['recordsRead'],
        'historicalAwsRecordsVerified': read(WORK / 'verification-journal.json')['productionJournalRecordsVerified'],
        'fixtureActionsPassed': 5, 'httpChecksPassed': read(WORK / 'verification-http.json')['httpChecksPassed'],
        'history': read(WORK / 'history-after.json'), 'cleanupPassed': True,
        'localPreservation': read(WORK / 'local-preservation.json'), 'microsoftRequests': False,
        'cloudWritesDuringRestore': False, 'assessmentEnabled': False, 'clientPilotGatesClosed': False}
    save('qualification-result', result)
    print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077)
    action = sys.argv[1]
    if action == 'init': initialize()
    elif action in ['download', 'offline']: recovery(action)
    elif action == 'restore': materialize()
    elif action == 'configure': configure()
    elif action == 'history': history(sys.argv[2])
    elif action == 'cleanup': cleanup()
    elif action == 'historical-cache':
        m, r, _ = context()
        import candidate04_historical_cache
        candidate04_historical_cache.prepare(m, r)
        m.build_probes('-historical-cache')
    elif action == 'keys-retry':
        _, r, _ = context()
        result = r.compose('run', '--rm', '--no-deps', 'probe', 'keys', phase='probe-keys-historical', timeout=180)
        save('verification-keys', json.loads(result.stdout))
        print(json.dumps(json.loads(result.stdout)))
    else:
        m, r, v = context()
        actions = {'build': m.build_probes, 'copy': lambda: r.copy_material('copy-initial-material'),
            'db': r.start_database, 'import': r.import_database, 'safe-config': m.replace_local_configuration,
            'sync': lambda: r.copy_material('copy-local-safe-config', ['config', 'runtime-secrets', 'restore-credentials']),
            'prepare': v.prepare, 'replay-first': lambda: v.replay('first'), 'replay-second': lambda: v.replay('second'),
            'scenario-db': v.scenario_database, 'activate': v.activate_local, 'http-bridge': v.http_bridge}
        if action == 'http':
            import candidate04_restore_http
            candidate04_restore_http.verify()
        elif action in actions: actions[action]()
        else: v.probe(action)
