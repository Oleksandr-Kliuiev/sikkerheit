"""Additive test-only Atera import release. Exact three-device scope; inherited pilot end; guarded rollback."""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import time

ENTRYPOINT = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location('monthly', ENTRYPOINT.with_name('monthly_report_release_remote.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
r = m.r
r.HERE = ENTRYPOINT.parent
r.ENTRYPOINT = ENTRYPOINT
r.RELEASE = Path('/opt/sikkerheit/releases') / r.HERE.name
r.ESCROW = r.ROOT / 'offline-material' / r.HERE.name
r.TIMER = 'sikkerheit-' + r.HERE.name + '-rollback'
r.OLD = 'sha256:5bd9d103e78e0979beb83011aa96aa68459ee2b50da1db45304eb283de0674b6'
MIGRATION = '0012_atera_inventory.sql'
KEY = r.ROOT / 'atera-inventory/api-key'
DEST = '/run/sikkerheit-atera/api-key'
ORG = '01a1798b-6988-7927-ab5a-52506309858d'
BINDINGS = [
    ('01a17995-0115-7263-becb-85dde7237e97', 898, '033b7eee-d806-4092-9c97-f41c06a55d5e', 'windows'),
    ('01a179a5-fc3c-72f4-898f-38f522564eec', 894, '3250c447-24e2-4bfe-8b30-8c3c7de11ab9', 'macos'),
    ('01a179a9-bb2f-77eb-b487-f17cac721727', 897, '337c49f8-34b0-471e-ad67-6f9bd87e16db', 'macos')]
ENV = {'AteraInventory__Enabled': 'true', 'AteraInventory__ApiKeyFile': DEST,
       'AteraInventory__IntervalMinutes': '5', 'AteraInventory__MaximumSourceAgeHours': '24',
       'AteraInventory__StopAt': '2026-11-05T08:30:00+00:00'}
for n, (device, agent, guid, platform) in enumerate(BINDINGS):
    for name, value in {'OrganizationId': ORG, 'DeviceId': device, 'CustomerId': '20', 'AgentId': str(agent),
                        'DeviceGuid': guid, 'Platform': platform}.items():
        ENV['AteraInventory__Bindings__' + str(n) + '__' + name] = value


def preserve(before, after, migration):
    expected = dict(x.split('=', 1) for x in before['env'])
    expected.update(ENV)
    assert dict(x.split('=', 1) for x in after['env']) == expected, 'Unexpected app environment'
    assert after['mounts'] == sorted(before['mounts'] + [[str(KEY), DEST, False]]), 'Unexpected mount changes'
    for key in ('jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes'):
        assert before[key] == after[key], 'Preservation failed: ' + key
    assert r.normalized_networks(before['networks']) == r.normalized_networks(after['networks'])
    assert after['migrations'] == before['migrations'] + ([] if migration in before['migrations'] else [migration])


def normalized(config, image, extra):
    value = json.loads(json.dumps(config))
    for name in ('app', 'migrate'):
        if name in value['services']: value['services'][name]['image'] = image
    if extra:
        app = value['services']['app']
        app['environment'].update(ENV)
        app.setdefault('volumes', []).append({'type': 'bind', 'source': str(KEY), 'target': DEST, 'read_only': True, 'bind': {'create_host_path': False}})
    return value


def update_operator(image, overlay):
    previous = {name: (r.OPERATOR / name).read_text() for name in ('control.py', 'context.json')}
    source = previous['control.py']; context = json.loads(previous['context.json'])
    assert "IMAGE='" + r.OLD + "'" in source and 'sql=scope_company_sql(sql,ORG)' in source
    r.save('operator-baseline', previous)
    updated = json.loads(json.dumps(context))
    for key in ('closedCommand', 'scheduledCommand'):
        updated[key].extend(['--file', str(overlay)])
        old = json.loads(r.run([*context[key], 'config', '--format', 'json']).stdout)
        new = json.loads(r.run([*updated[key], 'config', '--format', 'json']).stdout)
        assert normalized(old, new['services']['app']['image'], True) == new, 'Future operator changes exceed import'
    revised = source.replace("IMAGE='" + r.OLD + "'", "IMAGE='" + image + "'")
    compile(revised, 'control.py', 'exec')
    r.write_in_place(r.OPERATOR / 'context.json', (json.dumps(updated, indent=2) + '\n').encode())
    r.write_in_place(r.OPERATOR / 'control.py', revised.encode())
    r.save('operator-update', {'image': image, 'stopAt': updated['stopAt'], 'companyScopePreserved': True})


def rollback():
    r.restore_operator()
    r.run(json.loads((r.HERE / 'rollback.json').read_text())['command'], 180)
    r.ready()
    value = {'rolledBack': True, 'image': r.inspect()['Image'], 'ready': 200, 'additiveSchemaRetained': True}
    r.save('emergency-rollback', value)
    return value


def rehearse(expected, cols, identity):
    database = 'atera_verify_' + str(time.time_ns())
    r.run(['docker', 'exec', r.DB, 'createdb', '-U', 'postgres', database])
    try:
        with (r.HERE / 'local-backup/database.dump').open('rb') as data:
            result = r.subprocess.run(['docker', 'exec', '-i', r.DB, 'pg_restore', '-U', 'postgres', '--exit-on-error', '-d', database], stdin=data, capture_output=True, timeout=180)
        assert result.returncode == 0
        sql = (r.RELEASE / 'src/Sikkerheit.Host/Data/Migrations' / MIGRATION).read_text().replace('{{app_role}}', 'sikkerheit_app')
        if 'atera_inventory_run' not in cols:
            r.run(['docker', 'exec', r.DB, 'psql', '-X', '-qAt', '-U', 'postgres', '-d', database, '-v', 'ON_ERROR_STOP=1', '-c',
                "begin;" + sql + "insert into schema_migrations(name,sha256) values ('" + MIGRATION + "','" + identity['migrationSha256'] + "');commit;"])
        assert r.rows(database, cols) == expected
        tables = r.columns(database)
        assert {k: v for k, v in tables.items() if k in cols} == cols
        assert set(tables) - set(cols) == (set() if 'atera_inventory_run' in cols else {'atera_inventory_run'})
        r.save('migration-rehearsal', {'restoredCopy': True, 'existingTablesPreserved': len(cols), 'newTable': 'atera_inventory_run', 'migrationSha256': identity['migrationSha256']})
    finally: r.run(['docker', 'exec', r.DB, 'dropdb', '-U', 'postgres', database])


def preflight():
    approved = m.baseline()
    state = r.snapshot()
    assert state['image'] == r.OLD and len(state['migrations']) == 11
    result = {'ready': r.ready(), 'currentImage': state['image'], 'migrations': 11,
        'neighbors': len(state['neighbors']), 'approved': approved, 'candidateUploaded': (r.HERE / 'deployment.tar').is_file()}
    r.save('preflight', result)
    return result


def deploy():
    assert not (r.HERE / 'before.json').exists()
    approved = m.baseline()
    assert KEY.is_file() and not KEY.is_symlink() and KEY.stat().st_uid == 1654 and KEY.stat().st_mode & 0o777 == 0o400
    key_hash = r.sha(KEY)
    r.extract(r.HERE / 'deployment.tar', r.HERE)
    identity = json.loads((r.HERE / 'identity.json').read_text())
    assert identity['previousImageId'] == r.OLD and identity['migration'] == MIGRATION
    for name, digest in identity['artifacts'].items(): assert r.sha(r.HERE / name) == digest
    r.RELEASE.mkdir(mode=0o755)
    r.extract(r.HERE / 'source-candidate.tar.gz', r.RELEASE)
    assert r.sha(r.RELEASE / 'source-manifest.json') == identity['sourceManifestSha256']
    for row in json.loads((r.RELEASE / 'source-manifest.json').read_text())['files']: assert r.sha(r.RELEASE / row['path']) == row['sha256']
    r.run(['docker', 'load', '--input', str(r.HERE / 'image-candidate.tar.gz')], 240)
    before = r.snapshot(); r.save('before', before)
    assert before['image'] == r.OLD and len(before['migrations']) in (11, 12)
    if len(before['migrations']) == 12:
        assert before['migrations'][-1] == {'name': MIGRATION, 'sha256': identity['migrationSha256']}
    for row in before['migrations']: assert r.sha(r.RELEASE / 'src/Sikkerheit.Host/Data/Migrations' / row['name']) == row['sha256']
    migration = {'name': MIGRATION, 'sha256': identity['migrationSha256']}
    base = r.command(before['labels'])
    overlay = r.HERE / 'compose.image.json'
    overlay.write_text(json.dumps({'services': {'app': {'image': identity['image'], 'environment': ENV,
        'volumes': [{'type': 'bind', 'source': str(KEY), 'target': DEST, 'read_only': True, 'bind': {'create_host_path': False}}]}, 'migrate': {'image': identity['image']}}}))
    new = [*base, '--file', str(overlay)]
    old_config = json.loads(r.run([*base, '--profile', 'maintenance', 'config', '--format', 'json']).stdout)
    new_config = json.loads(r.run([*new, '--profile', 'maintenance', 'config', '--format', 'json']).stdout)
    assert normalized(old_config, identity['image'], True) == new_config, 'Compose changes exceed import'
    r.save('rollback', {'command': [*base, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app']})
    with (r.ROOT / '.maintenance.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert r.query("select json_build_object('n',(select count(*) from job where state='running'))")['n'] == 0
        now = r.snapshot()
        for key in ('image', 'env', 'mounts', 'neighbors', 'protectedHashes', 'migrations'): assert now[key] == before[key], 'Baseline drift: ' + key
        r.run(['systemd-run', '--unit=' + r.TIMER, '--on-active=10m', '--timer-property=AccuracySec=1s', '/usr/bin/python3', '-I', str(ENTRYPOINT), 'rollback'])
        r.run(['docker', 'stop', '--time', '60', r.APP])
        try:
            cols = r.columns(); original = r.rows(cols=cols)
            r.save('before-migration-rows', original)
            r.local_backup(original, cols)
            rehearse(original, cols, identity)
            r.run([*new, '--profile', 'maintenance', 'run', '--rm', '--no-deps', '--pull', 'never', 'migrate'], 240)
            assert r.rows(cols=cols) == original
            assert {k: v for k, v in r.columns().items() if k in cols} == cols
            assert set(r.columns()) - set(cols) == (set() if 'atera_inventory_run' in cols else {'atera_inventory_run'})
            update_operator(identity['imageId'], overlay)
            r.run([*new, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], 180)
            r.ready()
            after = r.snapshot(); preserve(before, after, migration)
            assert m.baseline() == approved and r.sha(KEY) == key_hash
            assert after['image'] == identity['imageId'] and r.policy() == identity['portalPolicy']
            assert r.portal_files() == identity['portalFiles']
            r.save('after', after)
            r.ESCROW.mkdir(mode=0o700)
            for name in ('identity.json', 'source-candidate.tar.gz', 'compose.image.json'): shutil.copyfile(r.HERE / name, r.ESCROW / name)
        except BaseException:
            rollback(); raise
        finally: r.run(['systemctl', 'stop', r.TIMER + '.timer'])
    value = {'deployed': True, 'image': after['image'], 'ready': 200, 'migrations': 12, 'existingTablesPreserved': len(cols),
        'neighborsPreserved': len(after['neighbors']), 'devices': 3, 'intervalMinutes': 5, 'stopAt': ENV['AteraInventory__StopAt'], 'baselinePreserved': True}
    r.save('deployment-result', value)
    return value


def final(scoped=False):
    before = json.loads((r.HERE / 'before.json').read_text())
    identity = json.loads((r.HERE / 'identity.json').read_text())
    after = r.snapshot()
    reviewed = None
    if scoped:
        name = '/parasol-e9dff3a873-crm-web-1'
        drift = json.loads((r.HERE / 'strict-final-drift.json').read_text())['neighbors']
        assert set(drift) == {name}
        row = drift[name]
        assert before['neighbors'][name] == row['before'] and after['neighbors'][name] == row['after']
        assert all(row['before'][k] == row['after'][k] for k in ('id', 'image', 'status'))
        assert row['after']['start'] == '2026-10-27T21:40:15.02672745Z'
        before['neighbors'][name] = row['after']
        foreign = row['after']['id']
        networks = {n['Id']: n for n in after['networks']}
        for network in before['networks']:
            if foreign in network.get('Containers', {}):
                current = networks[network['Id']]['Containers'][foreign]
                assert current['Name'] == name.removeprefix('/')
                network['Containers'][foreign] = current
        reviewed = {'name': name, 'sameContainerAndImage': True, 'restartAt': row['after']['start']}
    preserve(before, after, {'name': MIGRATION, 'sha256': identity['migrationSha256']})
    assert after['image'] == identity['imageId'] and r.ready() == 200
    assert r.portal_files() == identity['portalFiles']
    approved = m.baseline()
    assert KEY.stat().st_uid == 1654 and KEY.stat().st_mode & 0o777 == 0o400
    runs = r.query("select json_agg(r order by started_at) from (select period_key,started_at,completed_at,state,document from atera_inventory_run where organization_id='" + ORG + "') r")
    assert len(runs) >= 2 and len({x['period_key'] for x in runs}) == len(runs)
    expected = {(d, a, g, p) for d, a, g, p in BINDINGS}
    for row in runs:
        assert row['state'] == 'completed'
        devices = row['document']['devices']
        assert {(d['deviceId'], d['agentId'], d['deviceGuid'], next(p for x, a, g, p in BINDINGS if x == d['deviceId'])) for d in devices} == expected
        assert all(d['customerId'] == 20 and d['status'] == 'imported' for d in devices)
    assert r.rows(cols={'report': r.columns()['report']})['report'] == json.loads((r.HERE / 'before-migration-rows.json').read_text())['report']
    result = {'ready': 200, 'image': after['image'], 'runs': len(runs), 'devicesPerRun': 3,
        'migrations': 12, 'neighborsPreserved': len(after['neighbors']), 'reportsPreserved': True,
        'baseline': approved, 'privateReadOnlyKey': True, 'reviewedForeignRestart': reviewed,
        'strictInitialFinalPassed': not scoped}
    r.save('final', result)
    return result


if __name__ == '__main__': print(json.dumps({'preflight': preflight, 'deploy': deploy, 'rollback': rollback, 'final': final,
    'final-scoped': lambda: final(scoped=True)}[sys.argv[1]]()))
