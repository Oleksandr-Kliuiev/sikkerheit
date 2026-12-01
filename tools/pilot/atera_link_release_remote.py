"""Guarded test-only manual Atera link release. No external ticket/M365 mutations; additive schema rollback."""
import fcntl
import importlib.util
import json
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
r.OLD = 'sha256:1e7e185e274c7f213c1c0bb2a76180c0f9dd969d8bb6064295abae4affeaa884'
MIGRATION = '0013_finding_atera_link.sql'
FIELDS = ['atera_ticket_url', 'atera_ticket_linked_at', 'atera_ticket_linked_by']


def normalized(config, image):
    value = json.loads(json.dumps(config))
    for name in ('app', 'migrate'):
        if name in value['services']: value['services'][name]['image'] = image
    return value


def preserve(before, after, migration):
    for key in ('env', 'mounts', 'jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes'):
        assert before[key] == after[key], 'Preservation failed: ' + key
    assert r.normalized_networks(before['networks']) == r.normalized_networks(after['networks']), 'Network drift'
    assert after['migrations'] == before['migrations'] + [migration], 'Unexpected migrations'


def protected():
    key = r.ROOT / 'atera-inventory/api-key'
    assert key.is_file() and not key.is_symlink()
    stat = key.stat()
    assert stat.st_uid == 1654 and stat.st_mode & 0o777 == 0o400
    findings = r.query("select coalesce(json_agg(x order by id),'[]') from (select id,subject_id,technical_state,"
        "workflow_state,assessment_result,quality from finding where organization_id='" + r.COMPANY + "' and check_id='M365-003') x")
    assessments = r.query("select coalesce(json_agg(x order by subject_id),'[]') from (select distinct on (subject_id) "
        "subject_id,result,reason_code,assessment_mode,rule_id,rule_version,evaluated_policy_version from assessment "
        "where organization_id='" + r.COMPANY + "' and check_id='M365-003' and assessment_scope='current' "
        "order by subject_id,evaluated_at desc,id desc) x")
    return {'baseline': m.baseline(), 'ateraKeySha256': r.sha(key), 'ateraKeyUid': stat.st_uid,
            'ateraKeyMode': stat.st_mode & 0o777, 'm365003': findings, 'm365003Assessments': assessments}


def shape(cols):
    assert all(name not in cols['finding'] for name in FIELDS), 'Columns already present'
    return {**cols, 'finding': cols['finding'] + FIELDS}


def empty_links(database='sikkerheit'):
    assert r.query("select json_build_object('n',(select count(*) from finding where atera_ticket_url is not null "
        "or atera_ticket_linked_at is not null or atera_ticket_linked_by is not null))", database)['n'] == 0


def rollback():
    # Old EF mapping ignores new nullable columns. Links must not have been accepted before rollback is disarmed.
    if any(n in r.columns()['finding'] for n in FIELDS): empty_links()
    r.restore_operator()
    r.run(json.loads((r.HERE / 'rollback.json').read_text())['command'], 180)
    r.ready()
    assert r.inspect()['Image'] == r.OLD
    value = {'rolledBack': True, 'ready': 200, 'image': r.OLD, 'nullableSchemaRetained': True}
    r.save('emergency-rollback', value)
    return value


def rehearse(expected, cols, identity):
    database = 'atera_link_verify_' + str(time.time_ns())
    r.run(['docker', 'exec', r.DB, 'createdb', '-U', 'postgres', database])
    try:
        with (r.HERE / 'local-backup/database.dump').open('rb') as data:
            result = r.subprocess.run(['docker', 'exec', '-i', r.DB, 'pg_restore', '-U', 'postgres', '--exit-on-error', '-d', database],
                stdin=data, capture_output=True, timeout=180)
        assert result.returncode == 0, 'Restore failed'
        sql = (r.RELEASE / 'src/Sikkerheit.Host/Data/Migrations' / MIGRATION).read_text()
        r.run(['docker', 'exec', r.DB, 'psql', '-X', '-qAt', '-U', 'postgres', '-d', database, '-v', 'ON_ERROR_STOP=1', '-c',
            "begin;" + sql + "insert into schema_migrations(name,sha256) values ('" + MIGRATION + "','" + identity['migrationSha256'] + "');commit;"])
        assert r.rows(database, cols) == expected and r.columns(database) == shape(cols)
        empty_links(database)
        r.save('migration-rehearsal', {'restoredCopy': True, 'existingTablesPreserved': len(cols),
            'newTables': 0, 'findingNullableColumns': FIELDS, 'migrationSha256': identity['migrationSha256']})
    finally: r.run(['docker', 'exec', r.DB, 'dropdb', '-U', 'postgres', database])


def preflight():
    state = r.snapshot()
    assert state['image'] == r.OLD and len(state['migrations']) == 12
    shape(r.columns())
    value = {'ready': r.ready(), 'image': state['image'], 'migrations': 12, 'protected': protected(),
        'neighbors': len(state['neighbors']), 'bundleUploaded': (r.HERE / 'deployment.tar').is_file()}
    r.save('preflight', value)
    return value


def deploy():
    assert not (r.HERE / 'before.json').exists(), 'Already attempted; inspect evidence before retry'
    approved = protected()
    r.extract(r.HERE / 'deployment.tar', r.HERE)
    identity = json.loads((r.HERE / 'identity.json').read_text())
    assert identity['previousImageId'] == r.OLD and identity['migration'] == MIGRATION
    for name, digest in identity['artifacts'].items(): assert r.sha(r.HERE / name) == digest
    r.RELEASE.mkdir(mode=0o755)
    r.extract(r.HERE / 'source-candidate.tar.gz', r.RELEASE)
    assert r.sha(r.RELEASE / 'source-manifest.json') == identity['sourceManifestSha256']
    for row in json.loads((r.RELEASE / 'source-manifest.json').read_text())['files']:
        assert r.sha(r.RELEASE / row['path']) == row['sha256']
    r.run(['docker', 'load', '--input', str(r.HERE / 'image-candidate.tar.gz')], 240)
    before = r.snapshot()
    assert before['image'] == r.OLD and len(before['migrations']) == 12
    for row in before['migrations']:
        assert r.sha(r.RELEASE / 'src/Sikkerheit.Host/Data/Migrations' / row['name']) == row['sha256']
    env = dict(x.split('=', 1) for x in before['env'])
    assert all(env.get('AteraTickets__' + flag) == 'false' for flag in ('Enabled', 'LiveWritesApproved', 'ApiContractApproved'))
    r.save('before', before); r.save('protected-before', approved)
    base = r.command(before['labels'])
    overlay = r.HERE / 'compose.image.json'
    overlay.write_text(json.dumps({'services': {name: {'image': identity['image']} for name in ('app', 'migrate')}}))
    new = [*base, '--file', str(overlay)]
    old_config = json.loads(r.run([*base, '--profile', 'maintenance', 'config', '--format', 'json']).stdout)
    new_config = json.loads(r.run([*new, '--profile', 'maintenance', 'config', '--format', 'json']).stdout)
    assert normalized(old_config, identity['image']) == new_config, 'Compose changes exceed image'
    r.save('rollback', {'command': [*base, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'],
        'previousImage': r.OLD, 'liveDatabaseRestore': False})
    migration = {'name': MIGRATION, 'sha256': identity['migrationSha256']}
    with (r.ROOT / '.maintenance.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert r.query("select json_build_object('n',(select count(*) from job where state='running'))")['n'] == 0, 'Job running'
        now = r.snapshot()
        for key in ('image', 'env', 'mounts', 'neighbors', 'protectedHashes', 'migrations'):
            assert now[key] == before[key], 'Baseline drift: ' + key
        r.run(['systemd-run', '--unit=' + r.TIMER, '--on-active=10m', '--timer-property=AccuracySec=1s',
            '/usr/bin/python3', '-I', str(ENTRYPOINT), 'rollback'])
        r.run(['docker', 'stop', '--time', '60', r.APP])
        try:
            cols = r.columns(); original = r.rows(cols=cols)
            r.save('before-migration-columns', cols); r.save('before-migration-rows', original)
            r.local_backup(original, cols)
            rehearse(original, cols, identity)
            r.run([*new, '--profile', 'maintenance', 'run', '--rm', '--no-deps', '--pull', 'never', 'migrate'], 240)
            assert r.rows(cols=cols) == original, 'Existing row values changed'
            assert r.columns() == shape(cols), 'Unexpected schema changes'
            empty_links()
            r.update_operator(identity['imageId'], overlay)
            r.run([*new, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], 180)
            r.ready()
            after = r.snapshot(); preserve(before, after, migration)
            assert protected() == approved, 'Protected baseline or M365-003 changed'
            assert after['image'] == identity['imageId'] and r.policy() == identity['portalPolicy']
            assert r.portal_files() == identity['portalFiles']
            assert r.rows(cols={'report': cols['report']})['report'] == original['report']
            r.save('after', after)
            r.ESCROW.mkdir(mode=0o700)
            for name in ('identity.json', 'source-candidate.tar.gz', 'compose.image.json'):
                shutil.copyfile(r.HERE / name, r.ESCROW / name)
        except BaseException:
            rollback(); raise
        finally: r.run(['systemctl', 'stop', r.TIMER + '.timer'])
    value = {'deployed': True, 'image': after['image'], 'ready': 200, 'migrations': 13,
        'existingTablesPreserved': len(cols), 'neighborsPreserved': len(after['neighbors']), 'reportsPreserved': True,
        'protected': approved, 'ticketWritesEnabled': False}
    r.save('deployment-result', value)
    return value


def final():
    before = json.loads((r.HERE / 'before.json').read_text())
    identity = json.loads((r.HERE / 'identity.json').read_text())
    after = r.snapshot()
    preserve(before, after, {'name': MIGRATION, 'sha256': identity['migrationSha256']})
    assert after['image'] == identity['imageId'] and r.ready() == 200
    assert r.portal_files() == identity['portalFiles']
    assert protected() == json.loads((r.HERE / 'protected-before.json').read_text())
    cols = json.loads((r.HERE / 'before-migration-columns.json').read_text())
    assert r.columns() == shape(cols)
    expected = json.loads((r.HERE / 'before-migration-rows.json').read_text())
    assert r.rows(cols={'report': cols['report']})['report'] == expected['report']
    empty_links()
    value = {'ready': 200, 'image': after['image'], 'migrations': 13, 'reportsPreserved': True,
        'neighborsPreserved': len(after['neighbors']), 'protectedPreserved': True, 'realTicketLinksCreated': 0}
    r.save('final', value)
    return value


if __name__ == '__main__':
    print(json.dumps({'preflight': preflight, 'deploy': deploy, 'rollback': rollback, 'final': final}[sys.argv[1]]()))
