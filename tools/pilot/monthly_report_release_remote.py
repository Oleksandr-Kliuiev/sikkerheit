"""Owner-authorized test release with additive 0011, restored-copy rehearsal and guarded c13 rollback.

Once a monthly row exists, rollback refuses the old binary and leaves the database intact for forward repair.
The automatic timer is disarmed before any browser acceptance/report creation.
"""
import fcntl
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import time

ENTRYPOINT = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location('delivery', ENTRYPOINT.with_name('report_delivery_release_remote.py'))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
r.HERE = ENTRYPOINT.parent
r.ENTRYPOINT = ENTRYPOINT
r.RELEASE = Path('/opt/sikkerheit/releases/monthly-report-20261027-candidate14')
r.ESCROW = r.ROOT / 'offline-material/monthly-report-20261027-c14'
r.TIMER = 'sikkerheit-monthly-report-c14-rollback'
r.OLD = 'sha256:411870c7e315bbc383c06a9c4307818f23c2b08a07c237c38158ba17e0453eb4'
MIGRATION = '0011_monthly_report.sql'
POLICY_HASH = 'b8686515967ee8bfa38b04ab63e52f4178f224066608fa086edde45e428c4d15'
NEW_MIGRATION = True
REQUIRE_ZERO_MONTHLY = True


def baseline():
    value = r.query("select json_build_object('version',version,'configuration',configuration) from policy_revision "
                    "where organization_id='" + r.COMPANY + "' order by version desc limit 1")
    digest = r.hashlib.sha256(json.dumps(value['configuration'], sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    assert value['version'] == 4 and digest == POLICY_HASH, 'Accepted baseline drift'
    context = json.loads((r.OPERATOR / 'context.json').read_text())
    assert context['stopAt'] == '2026-11-05T08:30:00+00:00', 'Pilot cutoff drift'
    timer = r.run(['systemctl', 'show', 'sikkerheit-company-m365-observation-end.timer',
                   '--property=ActiveState,NextElapseUSecRealtime']).stdout.decode()
    assert 'ActiveState=active' in timer
    return {'policyVersion': 4, 'policyHash': digest, 'stopAt': context['stopAt'], 'timer': timer}


def preservation(before, after, migration):
    for key in ('env', 'mounts', 'jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes'):
        assert before[key] == after[key], 'Deployment preservation failed: ' + key
    assert r.normalized_networks(before['networks']) == r.normalized_networks(after['networks']), 'Network drift'
    assert after['migrations'] == before['migrations'] + ([migration] if NEW_MIGRATION else []), 'Unexpected migration history'


def rollback():
    # Fail closed before touching operator/image: an old lookup lacks kind and can become ambiguous.
    schema = r.columns()
    count = 0 if 'kind' not in schema['report'] else r.query(
        "select json_build_object('n',(select count(*) from report where kind='monthly'))")['n']
    if count and REQUIRE_ZERO_MONTHLY:
        r.save('rollback-refused', {'monthlyRows': count, 'databaseUnchanged': True, 'action': 'forward repair required'})
        raise RuntimeError('Refused old binary: monthly reports exist; preserve database and repair forward')
    r.restore_operator()
    command = json.loads((r.HERE / 'rollback.json').read_text())['command']
    r.run(command, 180)
    r.ready()
    result = {'rolledBack': True, 'image': r.inspect()['Image'], 'ready': 200, 'monthlyRows': count,
              'databaseRestoreOnLive': False, 'schemaRetained': len(r.query('select json_agg(name) from schema_migrations'))}
    r.save('emergency-rollback', result)
    return result


def rehearse(expected, cols, identity):
    """Apply the exact additive migration to a restored production copy; never restore onto the live DB."""
    database = 'monthly_verify_' + str(time.time_ns())
    r.run(['docker', 'exec', r.DB, 'createdb', '-U', 'postgres', database])
    try:
        with (r.HERE / 'local-backup/database.dump').open('rb') as data:
            result = r.subprocess.run(['docker', 'exec', '-i', r.DB, 'pg_restore', '-U', 'postgres',
                '--exit-on-error', '-d', database], stdin=data, capture_output=True, timeout=180)
        assert result.returncode == 0, 'Rehearsal restore failed'
        sql = (r.RELEASE / 'src/Sikkerheit.Host/Data/Migrations' / MIGRATION).read_text()
        command = ['docker', 'exec', r.DB, 'psql', '-X', '-qAt', '-U', 'postgres', '-d', database,
                   '-v', 'ON_ERROR_STOP=1', '-c']
        r.run([*command, "begin;" + sql + "insert into schema_migrations(name,sha256) values ('" + MIGRATION
               + "','" + identity['migrationSha256'] + "');commit;"])
        assert r.rows(database, cols) == expected, 'Rehearsal changed existing data'
        info = r.query("select json_build_object('migrations',(select count(*) from schema_migrations),"
            "'nonWeekly',(select count(*) from report where kind<>'weekly'),"
            "'unique',(select pg_get_constraintdef(oid) from pg_constraint where conname='report_kind_period_language_key'))", database)
        assert info['migrations'] == 11 and info['nonWeekly'] == 0
        assert info['unique'] == 'UNIQUE (organization_id, kind, period_start, language)'
        r.save('migration-rehearsal', {'restoredCopy': True, 'tablesPreserved': len(expected),
            'oldBinaryRollbackPrecondition': 'zero monthly rows', 'migrationSha256': identity['migrationSha256'], **info})
    finally:
        r.run(['docker', 'exec', r.DB, 'dropdb', '-U', 'postgres', database])


def preflight():
    state = r.snapshot()
    assert state['image'] == r.OLD and len(state['migrations']) == (10 if NEW_MIGRATION else 11)
    assert state['migrations'][-1]['name'] == ('0010_portal_overview.sql' if NEW_MIGRATION else MIGRATION)
    assert state['jobs'] == state['scheduler'] == 'true' and state['migrate'] == 'false'
    assert not r.RELEASE.exists() and not r.ESCROW.exists()
    r.ready()
    approved = baseline()
    r.save('preflight', {'snapshot': state, 'approvedBaseline': approved})
    return {'image': state['image'], 'migrations': len(state['migrations']), 'ready': 200, 'baselinePreserved': True}


def deploy():
    assert not (r.HERE / 'before.json').exists(), 'Already attempted; inspect evidence'
    approved = baseline()
    r.extract(r.HERE / 'deployment.tar', r.HERE)
    identity = json.loads((r.HERE / 'identity.json').read_text())
    assert identity['previousImageId'] == r.OLD and identity['migration'] == MIGRATION
    for name, digest in identity['artifacts'].items():
        assert r.sha(r.HERE / name) == digest
    r.RELEASE.mkdir(mode=0o755)
    r.extract(r.HERE / 'source-candidate.tar.gz', r.RELEASE)
    assert r.sha(r.RELEASE / 'source-manifest.json') == identity['sourceManifestSha256']
    for item in json.loads((r.RELEASE / 'source-manifest.json').read_text())['files']:
        assert r.sha(r.RELEASE / item['path']) == item['sha256']
    r.run(['docker', 'load', '--input', str(r.HERE / 'image-candidate.tar.gz')], 240)
    image = json.loads(r.run(['docker', 'image', 'inspect', identity['image']]).stdout)[0]
    assert image['Id'] == identity['imageId'] and image['Architecture'] == 'amd64'
    before = r.snapshot()
    r.save('before', before)
    assert before['image'] == r.OLD and len(before['migrations']) == (10 if NEW_MIGRATION else 11)
    for row in before['migrations']:
        assert r.sha(r.RELEASE / 'src/Sikkerheit.Host/Data/Migrations' / row['name']) == row['sha256']
    migration = {'name': MIGRATION, 'sha256': identity['migrationSha256']}
    base = r.command(before['labels'])
    overlay = r.HERE / 'compose.image.json'
    overlay.write_text(json.dumps({'services': {name: {'image': identity['image']} for name in ('app', 'migrate')}}))
    new = [*base, '--file', str(overlay)]
    old_config = json.loads(r.run([*base, '--profile', 'maintenance', 'config', '--format', 'json']).stdout)
    new_config = json.loads(r.run([*new, '--profile', 'maintenance', 'config', '--format', 'json']).stdout)
    for name in ('app', 'migrate'):
        new_config['services'][name]['image'] = old_config['services'][name]['image']
    assert old_config == new_config, 'Compose changes exceed image'
    r.save('rollback', {'command': [*base, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'],
        'previousImage': r.OLD, 'requiresZeroMonthlyRows': REQUIRE_ZERO_MONTHLY, 'databaseRestoreOnLive': False})
    with (r.ROOT / '.maintenance.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert r.query("select json_build_object('n',(select count(*) from job where state='running'))")['n'] == 0, 'Job running; retry later'
        now = r.snapshot()
        for key in ('image', 'env', 'mounts', 'neighbors', 'protectedHashes', 'migrations'):
            assert now[key] == before[key], 'Baseline drift: ' + key
        r.run(['systemd-run', '--unit=' + r.TIMER, '--on-active=10m', '--timer-property=AccuracySec=1s',
               '/usr/bin/python3', '-I', str(ENTRYPOINT), 'rollback'])
        r.run(['docker', 'stop', '--time', '60', r.APP])
        try:
            cols = r.columns()
            original_rows = r.rows(cols=cols)
            r.save('before-migration-rows', original_rows)
            r.local_backup(original_rows, cols)
            if NEW_MIGRATION:
                rehearse(original_rows, cols, identity)
            r.run([*new, '--profile', 'maintenance', 'run', '--rm', '--no-deps', '--pull', 'never', 'migrate'], 240)
            assert r.rows(cols=cols) == original_rows, 'Migration changed existing row values'
            current_cols = r.columns()
            assert current_cols == ({**cols, 'report': cols['report'] + ['kind']} if NEW_MIGRATION else cols), 'Unexpected schema change'
            if NEW_MIGRATION:
                assert r.query("select json_build_object('n',(select count(*) from report where kind<>'weekly'))")['n'] == 0
            assert r.query('select json_agg(json_build_object(\'name\',name,\'sha256\',sha256) order by name) from schema_migrations') == before['migrations'] + ([migration] if NEW_MIGRATION else [])
            r.save('after-migration-rows', original_rows)
            r.update_operator(identity['imageId'], overlay)
            r.run([*new, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], 180)
            r.ready()
            after = r.snapshot()
            preservation(before, after, migration)
            assert baseline() == approved
            assert after['image'] == identity['imageId'] and r.policy() == identity['portalPolicy']
            assert r.portal_files() == identity['portalFiles']
            for name, key in [('Sikkerheit.Host.dll', 'hostAssemblySha256'), ('Sikkerheit.Contracts.dll', 'contractsAssemblySha256')]:
                assert r.run(['docker', 'exec', r.APP, 'sha256sum', '/app/' + name]).stdout.decode().split()[0] == identity[key]
            r.save('after', after)
            r.ESCROW.mkdir(mode=0o700)
            for name in ('identity.json', 'source-candidate.tar.gz', 'compose.image.json'):
                shutil.copyfile(r.HERE / name, r.ESCROW / name)
            shutil.copyfile(r.RELEASE / 'source-manifest.json', r.ESCROW / 'source-manifest.json')
        except BaseException:
            rollback()
            raise
        finally:
            r.run(['systemctl', 'stop', r.TIMER + '.timer'])
    result = {'deployed': True, 'image': identity['imageId'], 'previousImage': r.OLD, 'ready': 200,
        'migration': migration if NEW_MIGRATION else None, 'migrations': 11, 'existingTablesPreserved': len(original_rows),
        'neighborsPreserved': len(after['neighbors']), 'portalFilesVerified': len(identity['portalFiles']),
        'approvedBaselinePreserved': True, 'companyCutoffPreserved': True, 'rollbackTimerDisarmed': True}
    r.save('deployment-result', result)
    return result


def final():
    before = json.loads((r.HERE / 'before.json').read_text())
    identity = json.loads((r.HERE / 'identity.json').read_text())
    after = r.snapshot()
    preservation(before, after, {'name': MIGRATION, 'sha256': identity['migrationSha256']})
    assert after['image'] == identity['imageId'] and r.policy() == identity['portalPolicy']
    assert r.portal_files() == identity['portalFiles']
    approved = baseline()
    r.ready()
    r.save('final', after)
    return {'image': after['image'], 'ready': 200, 'migrations': 11, 'neighborsPreserved': len(after['neighbors']),
        'portalFilesVerified': len(identity['portalFiles']), 'approvedBaseline': approved}


if __name__ == '__main__':
    actions = {'preflight': preflight, 'deploy': deploy, 'final': final, 'rollback': rollback}
    print(json.dumps(actions[sys.argv[1]]()))
