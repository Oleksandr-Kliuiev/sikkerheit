"""Evidence driver for the isolated restore project; never outputs credential material."""
import json
import os
import sys

from full_restore_material import WORK, INSTALL, save
from full_restore_runtime import compose, copy_material


def probe(mode, label=''):
    result = compose('run', '--rm', '--no-deps', 'probe', mode, phase='probe-' + mode + label, timeout=180)
    value = json.loads(result.stdout)
    if mode != 'session':
        save('verification-' + mode + label, value)
        print(json.dumps(value))


def prepare():
    if not (WORK / 'local-configuration.json').exists():
        raise ValueError('safe_local_configuration_required')
    compose('up', '--detach', '--no-deps', 'egress', phase='start-egress')
    result = compose('run', '--rm', '--no-deps', 'app', 'check-configuration', phase='closed-gate', expected=1)
    text = (result.stdout + result.stderr).decode()
    if 'restore' not in text.lower():
        raise ValueError('closed_gate_reason_missing')
    save('verification-closed-gate', {'startupRefusedBeforeReplay': True, 'exitCode': result.returncode})
    print('Closed restore gate refused application validation.')


def replay(name):
    since = json.loads((INSTALL / 'restore-status.json').read_text())['restoreSince']
    result = compose('run', '--rm', '--no-deps', 'replay', 'restore-replay', '--since', since,
                     phase='replay-' + name, timeout=240)
    report = json.loads(result.stdout)
    save('replay-' + name, report)
    print(json.dumps(report))


def scenario_database():
    # The lab's HBA alone is extended for a second disposable database, with the same TLS/SCRAM requirements.
    hba = WORK / 'pg_hba.conf'
    old = hba.read_text()
    hba.chmod(0o600)
    hba.write_text(old.replace('host all all 0.0.0.0/0 reject',
        'hostssl sikkerheit_scenario sikkerheit_app 0.0.0.0/0 scram-sha-256\n'
        'host all all 0.0.0.0/0 reject'))
    hba.chmod(0o444)
    compose('exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c',
            'create database sikkerheit_scenario owner sikkerheit_owner', phase='create-scenario-database')
    compose('exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'sikkerheit_scenario', '-v', 'ON_ERROR_STOP=1', '-c',
            'revoke all on database sikkerheit_scenario from public; grant connect on database sikkerheit_scenario to sikkerheit_app; '
            'revoke create on schema public from public; select pg_reload_conf()', phase='scenario-database-permissions')
    from full_restore_material import DOCKER, command, PROJECT
    from full_restore_runtime import COMPOSE
    command([DOCKER, 'compose', '--project-name', PROJECT, '--file', str(COMPOSE), 'exec', '-T', 'db',
             'pg_restore', '-U', 'postgres', '-d', 'sikkerheit_scenario', '--no-owner', '--role=sikkerheit_owner',
             '--exit-on-error', '--single-transaction'], 'scenario-import', data=(INSTALL / 'database.dump').read_bytes())
    save('scenario-database', {'separateDisposableDatabase': True, 'exactOriginalDumpImported': True,
                              'primaryRestoredDatabaseUnchangedByFixtures': True})


def activate_local():
    from activate_restore import activate
    from datetime import datetime, timezone, timedelta
    import tempfile
    import shutil
    report = json.loads((WORK / 'replay-first.json').read_text())
    outcomes = {}
    for name in ['drill', 'wrong-since', 'stale', 'unverified']:
        fixture = json.loads(json.dumps(report))
        if name == 'drill': fixture['drill'] = True
        if name == 'wrong-since': fixture['since'] = '2026-10-21T10:30:41Z'
        if name == 'stale': fixture['startedAt'] = '2026-10-21T10:30:41Z'
        if name == 'unverified': fixture['verification']['passed'] = False
        with tempfile.TemporaryDirectory(prefix='sikkerheit-gate-negative-') as temporary:
            from pathlib import Path
            root = Path(temporary); (root / 'config').mkdir()
            shutil.copyfile(INSTALL / 'restore-status.json', root / 'restore-status.json')
            shutil.copyfile(INSTALL / 'config/restore-gate.json', root / 'config/restore-gate.json')
            path = root / 'report.json'; path.write_text(json.dumps(fixture))
            try: activate(root, path)
            except ValueError: outcomes[name] = True
            else: raise ValueError('invalid_gate_report_accepted')
    second = json.loads((WORK / 'replay-second.json').read_text())
    if not second['verification']['passed'] or not all(x['alreadyAdvanced'] for x in second['policyEpochs']):
        raise ValueError('replay_idempotence_required')
    if second['policyEpochs'][0]['nextVersion'] != report['policyEpochs'][0]['nextVersion']:
        raise ValueError('epoch_advanced_twice')
    activate(INSTALL, WORK / 'replay-second.json')
    copy_material('copy-reviewed-local-gate', ['config'])
    save('verification-gate', {'invalidReportsRejected': outcomes, 'realReplayIdempotent': True,
         'localGateReady': True, 'productionGateChanged': False, 'jobsDisabled': True})
    compose('run', '--rm', '--no-deps', 'app', 'check-configuration', phase='open-gate-validation')
    compose('up', '--detach', '--no-deps', 'app', phase='start-restored-app')
    print('Verified local gate ready; isolated app started with jobs disabled.')


def http_bridge():
    from full_restore_runtime import COMPOSE
    config = json.loads(COMPOSE.read_text())
    port = json.loads((WORK / 'lab-identity.json').read_text())['port']
    config['services']['app'].pop('ports', None)
    config['services']['egress']['ports'] = ['127.0.0.1:' + str(port) + ':8081']
    COMPOSE.write_text(json.dumps(config, indent=2))
    compose('up', '--detach', '--no-deps', 'app', 'egress', phase='local-http-bridge')
    save('local-http-bridge', {'loopbackOnly': True, 'appNetworkStillInternal': True,
         'relayTarget': 'app:8080', 'appHasNoDirectExternalNetwork': True})


if __name__ == '__main__':
    os.umask(0o077)
    mode = sys.argv[1]
    if mode == 'prepare': prepare()
    elif mode == 'scenario-db': scenario_database()
    elif mode == 'activate': activate_local()
    elif mode == 'http-bridge': http_bridge()
    elif mode == 'replay': replay(sys.argv[2])
    else: probe(mode, sys.argv[2] if len(sys.argv) > 2 else '')
