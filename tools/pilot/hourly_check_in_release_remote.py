"""Hourly check-in default: replace Contracts only; preserve application state and runtime configuration."""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import time

HERE = Path('/srv/sikkerheit-test-artifacts/hourly-check-in-20261026-retry01')
RELEASE = Path('/opt/sikkerheit/releases/hourly-check-in-20261026-candidate09-retry01')
ROLLBACK = 'sikkerheit-hourly-check-in-candidate09-rollback'
TAG = 'sikkerheit-vps:hourly-check-in-20261026-candidate09'
spec = importlib.util.spec_from_file_location('hourly_check_in_state', Path(__file__).with_name('hourly_check_in_state.py'))
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)


def save(name, value):
    with (HERE / (name + '.json')).open('x') as output:
        json.dump(value, output, indent=2)
        output.write('\n')


def extract(path, destination):
    with tarfile.open(path) as archive:
        for item in archive.getmembers():
            name = Path(item.name)
            if name.is_absolute() or '..' in name.parts or not (item.isfile() or item.isdir()):
                raise RuntimeError('Unsafe artifact member')
        archive.extractall(destination, filter='data')


def image_only(before, after, image):
    expected = json.loads(json.dumps(before))
    expected['services']['app']['image'] = image
    if expected != after:
        raise RuntimeError('Compose changes exceed the app image')


def operator_proposal(image_id, overlay):
    source = (state.OPERATOR / 'control.py').read_text()
    original = json.loads((state.OPERATOR / 'context.json').read_text())
    marker = "IMAGE='" + state.OLD + "'"
    if source.count(marker) != 1 or 'sql=scope_company_sql(sql,ORG)' not in source or original['stopAt'] != state.CUTOFF:
        raise RuntimeError('Unexpected company operator or cutoff')
    revised = source.replace(marker, "IMAGE='" + image_id + "'")
    compile(revised, 'control.py', 'exec')
    context = json.loads(json.dumps(original))
    for key in ['closedCommand', 'scheduledCommand']:
        if not context[key] or context[key][:2] != ['docker', 'compose']:
            raise RuntimeError('Unexpected future operator command')
        context[key].extend(['--file', str(overlay)])
        before = json.loads(state.run([*original[key], 'config', '--format', 'json']))
        after = json.loads(state.run([*context[key], 'config', '--format', 'json']))
        image_only(before, after, TAG)
    return {'control.py': revised, 'context.json': json.dumps(context, indent=2) + '\n'}


def unpack():
    if (HERE / 'identity.json').exists():
        raise RuntimeError('Artifact already unpacked; inspect the completed plan')
    extract(HERE / 'deployment.tar', HERE)
    identity = json.loads((HERE / 'identity.json').read_text())
    if identity['image'] != TAG or identity['previousImageId'] != state.OLD or identity.get('changeScope') != 'hourly-check-in-default':
        raise RuntimeError('Unexpected artifact identity')
    for name, digest in identity['artifacts'].items():
        if Path(name).name != name or state.sha(HERE / name) != digest:
            raise RuntimeError('Artifact checksum mismatch')
    state.run(['docker', 'load', '--input', str(HERE / 'image-candidate.tar.gz')], 240)
    image = json.loads(state.run(['docker', 'image', 'inspect', TAG]))[0]
    base = json.loads(state.run(['docker', 'image', 'inspect', state.OLD]))[0]
    if image['Id'] != identity['imageId'] or image['Architecture'] != 'amd64':
        raise RuntimeError('Loaded image differs')
    if image['RootFS']['Layers'][:len(base['RootFS']['Layers'])] != base['RootFS']['Layers'] or image['Config'] != base['Config']:
        raise RuntimeError('Base image layers or runtime configuration changed')
    if RELEASE.exists():
        raise RuntimeError('Release directory already exists')
    RELEASE.mkdir(mode=0o755)
    extract(HERE / 'source.tar', RELEASE)
    shutil.copyfile(HERE / 'identity.json', RELEASE / 'identity.json')
    overlay = HERE / 'compose.image.json'
    overlay.write_text(json.dumps({'services': {'app': {'image': TAG}}}) + '\n')
    stage_probe(identity)
    verify_default_image(identity)
    app = state.inspect()
    before = state.snapshot()
    state.validate_baseline(before)
    state.ready()
    if before['migrations'] != identity['migrations']:
        raise RuntimeError('Committed migrations do not match the VPS')
    old_command = state.command(app)
    new_command = [*old_command, '--file', str(overlay)]
    old_config = json.loads(state.run([*old_command, '--profile', 'maintenance', 'config', '--format', 'json']))
    new_config = json.loads(state.run([*new_command, '--profile', 'maintenance', 'config', '--format', 'json']))
    image_only(old_config, new_config, TAG)
    baseline = {name: (state.OPERATOR / name).read_text() for name in ['control.py', 'context.json']}
    proposal = operator_proposal(identity['imageId'], overlay)
    save('operator-baseline', baseline)
    save('operator-proposal', proposal)
    save('plan-baseline', before)
    save('commands', {'old': old_command, 'new': new_command})
    save('rollback', {'command': [*old_command, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'],
                      'image': state.OLD, 'databaseRestore': False})
    result = {'planned': True, 'image': identity['imageId'], 'gitCommit': identity['gitCommit'], 'changeScope': 'hourly-check-in-default',
              'migrations': 10, 'migrationRun': False, 'operatorCommandsChangeOnlyAppImage': 2,
              'cutoff': before['cutoff'], 'neighbors': len(before['neighbors']), 'ready': 200}
    save('plan', result)
    return result


def operator_is(name):
    expected = json.loads((HERE / ('operator-' + name + '.json')).read_text())
    return all((state.OPERATOR / key).read_text() == value for key, value in expected.items())


def set_operator(name):
    expected = json.loads((HERE / ('operator-' + name + '.json')).read_text())
    for key, value in expected.items():
        state.write_existing(state.OPERATOR / key, value.encode())


def wait_ready():
    for _ in range(60):
        try:
            state.ready()
            return
        except (OSError, RuntimeError):
            time.sleep(1)
    raise RuntimeError('Updated app did not become ready')


def stage_probe(identity):
    # Bind only a public executable directory into the unprivileged checker; keep evidence private.
    folder = HERE / 'probe-runtime'
    folder.mkdir(mode=0o755)
    target = folder / 'PolicyDefaultsProbe.dll'
    shutil.copyfile(HERE / target.name, target)
    if state.sha(target) != identity['artifacts'][target.name]:
        raise RuntimeError('Probe executable checksum differs')
    target.chmod(0o444)
    folder.chmod(0o555)


def verify_default_image(identity):
    raw = state.run(['docker', 'run', '--rm', '--network=none', '--read-only', '--cap-drop=ALL',
                     '--security-opt=no-new-privileges', '--mount',
                     'type=bind,source=' + str(HERE / 'probe-runtime') + ',target=/probe,readonly',
                     '--entrypoint', 'dotnet', identity['imageId'], 'exec',
                     '--runtimeconfig', '/app/Sikkerheit.Host.runtimeconfig.json',
                     '--depsfile', '/app/Sikkerheit.Host.deps.json', '/probe/PolicyDefaultsProbe.dll'])
    if json.loads(raw) != identity['defaultProbe']:
        raise RuntimeError('Default policy probe differs from the verified candidate')
    if identity['defaultProbe']['checkInIntervalHours'] != 1 or identity['defaultProbe']['scanIntervalHours'] != 24:
        raise RuntimeError('Unexpected check-in or scan default')


def verify_files(identity):
    expected = {**identity['assemblies'], **{'wwwroot/' + name: digest for name, digest in identity['portalFiles'].items()}}
    raw = state.run(['docker', 'exec', state.APP, 'sha256sum', *('/app/' + name for name in expected)])
    actual = {line.split(None, 1)[1].removeprefix('/app/'): line.split(None, 1)[0] for line in raw.decode().splitlines()}
    if actual != expected:
        raise RuntimeError('Deployed assemblies or portal files differ')
    verify_default_image(identity)


def rollback():
    identity = json.loads((HERE / 'identity.json').read_text())
    current = state.inspect()
    if current['Image'] not in [state.OLD, identity['imageId']]:
        raise RuntimeError('Refusing to roll back another deployment')
    if not operator_is('baseline'):
        if not operator_is('proposal'):
            # A partial write can leave one file in each expected state, but never accept other content.
            baseline = json.loads((HERE / 'operator-baseline.json').read_text())
            proposal = json.loads((HERE / 'operator-proposal.json').read_text())
            if any((state.OPERATOR / key).read_text() not in [value, proposal[key]] for key, value in baseline.items()):
                raise RuntimeError('Operator changed outside this deployment')
        set_operator('baseline')
    command = json.loads((HERE / 'rollback.json').read_text())['command']
    state.run(command, 180)
    wait_ready()
    if state.inspect()['Image'] != state.OLD:
        raise RuntimeError('Rollback did not restore the original image')
    result = {'rolledBack': True, 'image': state.OLD, 'ready': 200, 'databaseRestore': False}
    (HERE / ('rollback-executed-' + str(time.time_ns()) + '.json')).write_text(json.dumps(result))
    return result


def deploy():
    if (HERE / 'before.json').exists():
        raise RuntimeError('Already attempted; inspect evidence before retry')
    identity = json.loads((HERE / 'identity.json').read_text())
    planned = json.loads((HERE / 'plan-baseline.json').read_text())
    commands = json.loads((HERE / 'commands.json').read_text())
    with (state.ROOT / '.maintenance.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = state.snapshot()
        state.validate_baseline(before)
        state.preserve(planned, before)
        if before['appId'] != planned['appId'] or not operator_is('baseline'):
            raise RuntimeError('Deployment baseline changed')
        save('before', before)
        state.run(['systemd-run', '--unit=' + ROLLBACK, '--on-active=10m', '--timer-property=AccuracySec=1s',
                   '/usr/bin/python3', '-I', str(HERE / 'hourly_check_in_release_remote.py'), 'rollback'])
        started = time.time()
        try:
            state.run(['docker', 'stop', '--time', '60', state.APP])
            # With the app stopped, no assessment or agent intake can change the protected rows.
            if state.scoped_rows() != before['scopedRows']:
                raise RuntimeError('Scoped data changed before app stop')
            set_operator('proposal')
            state.run([*commands['new'], 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], 180)
            wait_ready()
            after = state.snapshot()
            state.preserve(before, after)
            if after['image'] != identity['imageId'] or not operator_is('proposal'):
                raise RuntimeError('Deployment image or operator differs')
            verify_files(identity)
            save('after', after)
        except BaseException:
            rollback()
            state.run(['systemctl', 'stop', ROLLBACK + '.timer'])
            raise
        state.run(['systemctl', 'stop', ROLLBACK + '.timer'])
        result = {'deployed': True, 'image': after['image'], 'previousImage': state.OLD, 'gitCommit': identity['gitCommit'],
                  'ready': 200, 'secondsUntilReadyAndVerified': round(time.time() - started, 2),
                  'neighborsPreserved': len(after['neighbors']), 'protectedFilesPreserved': len(after['protectedFiles']),
                  'companyAndLinuxTablesPreserved': len(after['scopedRows']), 'cutoff': after['cutoff'],
                  'jobs': after['jobs'], 'scheduler': after['scheduler'], 'migrations': 10, 'migrationRun': False}
        save('deployment-result', result)
        return result


def final():
    before = json.loads((HERE / 'before.json').read_text())
    identity = json.loads((HERE / 'identity.json').read_text())
    after = state.snapshot()
    state.preserve(before, after)
    state.ready()
    verify_files(identity)
    if after['image'] != identity['imageId'] or after['restarts'] or not operator_is('proposal'):
        raise RuntimeError('Final app or operator differs')
    save('final', after)
    return {'ready': 200, 'image': after['image'], 'neighborsPreserved': len(after['neighbors']),
            'companyAndLinuxDataPreserved': True, 'pilotSettingsPreserved': True, 'restarts': after['restarts']}


if __name__ == '__main__':
    os.umask(0o077)
    if Path(__file__).resolve().parent != HERE:
        raise RuntimeError('Only the verified VPS artifact directory may execute this controller')
    actions = {'plan': unpack, 'deploy': deploy, 'final': final, 'rollback': rollback}
    print(json.dumps(actions[sys.argv[1]]()))
