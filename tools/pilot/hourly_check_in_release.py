"""Deploy only the hourly default in Contracts, preserving the verified candidate08 application."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/agent-hourly-deploy-20261026'
TARGET = '/srv/sikkerheit-test-artifacts/hourly-check-in-20261026-retry01'
BASE = 'sha256:ae105819c05128ecde0d061d4c2728f44dedf347b862e0907d66ac1ce18d0c37'
BASE_TAG = 'sikkerheit-vps:portal-ux-20261025-candidate08'
TAG = 'sikkerheit-vps:hourly-check-in-20261026-candidate09'
COMMIT = '9300e17addfe9cd0d6b273ee4c4f48aca0f52dd1'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']
HELPERS = ['hourly_check_in_release_remote.py', 'hourly_check_in_state.py']


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(name, value):
    with (WORK / (name + '.json')).open('x') as output:
        json.dump(value, output, indent=2)
        output.write('\n')


def run(args, phase, timeout=120):
    result = subprocess.run(args, capture_output=True, cwd=ROOT, timeout=timeout)
    (WORK / (phase + '.stdout.private')).write_bytes(result.stdout)
    (WORK / (phase + '.stderr.private')).write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError('Failed ' + phase + '; inspect private evidence')
    return result.stdout


def check_source():
    """Refuse unrelated work: all committed files match, except exactly one OpenAPI default."""
    original = WORK / 'source.tar'
    frozen = WORK / 'baseline-source.tar'
    if not frozen.exists():
        original.rename(frozen)
    with tarfile.open(frozen) as archive:
        members = archive.getmembers()
        for member in members:
            if not member.isfile():
                continue
            before = archive.extractfile(member).read()
            after = (WORK / 'source' / member.name).read_bytes()
            if member.name == 'development-package/specs/openapi.json':
                expected = json.loads(before)
                expected['components']['schemas']['PolicyConfiguration']['properties']['agent']['properties'][
                    'checkInIntervalHours']['default'] = 1
                if expected != json.loads(after):
                    raise RuntimeError('OpenAPI changes exceed the check-in default')
            elif before != after:
                raise RuntimeError('Frozen source differs: ' + member.name)
    # Preserve the exact modified sources as a reviewable release artifact.
    if not original.exists():
        with tarfile.open(original, 'x') as output:
            for member in members:
                if member.isfile():
                    output.add(WORK / 'source' / member.name, arcname=member.name)
            for name in ['Program.cs', 'PolicyDefaultsProbe.csproj']:
                output.add(WORK / 'probe' / name, arcname='probe/' + name)


def probe(image, phase):
    folder = WORK / 'probe/bin/Release/net10.0'
    raw = run(['docker', 'run', '--rm', '--network=none', '--read-only', '--cap-drop=ALL',
               '--security-opt=no-new-privileges', '--mount',
               'type=bind,source=' + str(folder) + ',target=/probe,readonly', '--entrypoint', 'dotnet', image,
               'exec', '--runtimeconfig', '/app/Sikkerheit.Host.runtimeconfig.json',
               '--depsfile', '/app/Sikkerheit.Host.deps.json', '/probe/PolicyDefaultsProbe.dll'], phase)
    return json.loads(raw)


def inventory(image, phase):
    raw = run(['docker', 'run', '--rm', '--network=none', '--read-only', '--entrypoint', 'sh', image,
               '-c', 'find /app -type f -exec sha256sum {} +'], phase)
    return {line.split(None, 1)[1].removeprefix('/app/'): line.split(None, 1)[0]
            for line in raw.decode().splitlines()}


def compare_probes(before, after):
    if before['checkInIntervalHours'] != 4 or after['checkInIntervalHours'] != 1:
        raise RuntimeError('Unexpected default interval')
    for key in ['scanIntervalHours', 'scanJitterMinutes', 'defaultPolicyHashExceptCheckIn',
                'openApiHashExceptCheckInDefault', 'methodBodiesHash', 'validationErrors']:
        if before[key] != after[key]:
            raise RuntimeError('Unexpected semantic change: ' + key)
    if after['scanIntervalHours'] != 24 or after['scanJitterMinutes'] != 10 or after['validationErrors'] != 0:
        raise RuntimeError('Invalid scan defaults or policy')
    resources = dict(after['resources'])
    resources['Sikkerheit.Contracts.openapi.json'] = before['resources']['Sikkerheit.Contracts.openapi.json']
    if resources != before['resources']:
        raise RuntimeError('Other embedded resources changed')


def build():
    if (WORK / 'image.json').exists():
        raise RuntimeError('Candidate already sealed; do not rebuild it')
    check_source()
    base = json.loads(run(['docker', 'image', 'inspect', BASE_TAG], 'base-inspect'))[0]
    if base['Id'] != BASE or base['Architecture'] != 'amd64':
        raise RuntimeError('Unexpected local base')
    context = WORK / 'image'
    context.mkdir(exist_ok=True)
    shutil.copyfile(WORK / 'contracts/Sikkerheit.Contracts.dll', context / 'Sikkerheit.Contracts.dll')
    (context / 'Dockerfile').write_text('FROM ' + BASE_TAG + '\nCOPY --chmod=0555 Sikkerheit.Contracts.dll /app/Sikkerheit.Contracts.dll\n')
    run(['docker', 'build', '--network=none', '--pull=false', '--platform=linux/amd64', '-t', TAG,
         str(context)], 'image-build')
    image = json.loads(run(['docker', 'image', 'inspect', TAG], 'image-inspect'))[0]
    if image['RootFS']['Layers'][:len(base['RootFS']['Layers'])] != base['RootFS']['Layers'] or image['Config'] != base['Config']:
        raise RuntimeError('Base layers or runtime configuration changed')
    before, after = probe(BASE, 'baseline-probe'), probe(image['Id'], 'candidate-probe')
    compare_probes(before, after)
    old_files = inventory(BASE, 'baseline-files')
    files = inventory(image['Id'], 'candidate-files')
    differences = [name for name in old_files.keys() | files.keys() if old_files.get(name) != files.get(name)]
    if differences != ['Sikkerheit.Contracts.dll']:
        raise RuntimeError('Application file changes exceed Contracts')
    identity = {'image': TAG, 'imageId': image['Id'], 'previousImageId': BASE,
                'changeScope': 'hourly-check-in-default', 'gitCommit': COMMIT, 'defaultProbe': after,
                'assemblies': {name: files[name] for name in ['Sikkerheit.Host.dll', 'Sikkerheit.Contracts.dll']},
                'portalFiles': {name.removeprefix('wwwroot/'): digest for name, digest in files.items()
                                if name.startswith('wwwroot/')},
                'migrations': json.loads((ROOT / '.dev/portal-ux-release-20261025/identity.json').read_text())['migrations']}
    save('image', identity)
    save('verification', {'changedApplicationFiles': differences, 'baselineProbe': before, 'candidateProbe': after,
                          'runtimeConfigurationPreserved': True, 'portalFilesPreserved': len(identity['portalFiles'])})
    return {'built': True, 'image': image['Id'], 'changedFiles': differences, 'checkInHours': 1, 'scanHours': 24}


def export():
    with (WORK / 'image-candidate.tar.gz').open('xb') as output:
        process = subprocess.Popen(['docker', 'save', TAG], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with gzip.GzipFile(fileobj=output, mode='wb', mtime=0) as compressed:
            shutil.copyfileobj(process.stdout, compressed)
        errors = process.stderr.read()
        if process.wait():
            raise RuntimeError('Image export failed: ' + errors.decode()[:100])
    probe_dll = WORK / 'PolicyDefaultsProbe.dll'
    shutil.copyfile(WORK / 'probe/bin/Release/net10.0/PolicyDefaultsProbe.dll', probe_dll)
    identity = json.loads((WORK / 'image.json').read_text())
    names = ['image-candidate.tar.gz', 'source.tar', 'PolicyDefaultsProbe.dll']
    identity['artifacts'] = {name: sha(WORK / name) for name in names}
    save('identity', identity)
    with tarfile.open(WORK / 'deployment.tar', 'x') as archive:
        for name in ['identity.json', *names]:
            archive.add(WORK / name, arcname=name, recursive=False)
    save('bundle', {'sha256': sha(WORK / 'deployment.tar'), 'bytes': (WORK / 'deployment.tar').stat().st_size})
    return {'exported': True, 'sha256': sha(WORK / 'deployment.tar')}


def upload():
    run([*SSH, 'umask 077; mkdir ' + TARGET], 'create-target')
    paths = [WORK / 'deployment.tar', *(ROOT / 'tools/pilot' / name for name in HELPERS)]
    run(['scp', '-q', *(str(path) for path in paths), 'vardahei-vps:' + TARGET + '/'], 'upload', 300)
    reply = run([*SSH, 'sha256sum ' + ' '.join(TARGET + '/' + path.name for path in paths)], 'upload-proof')
    actual = {Path(line.split(None, 1)[1]).name: line.split(None, 1)[0] for line in reply.decode().splitlines()}
    if actual != {path.name: sha(path) for path in paths}:
        raise RuntimeError('Uploaded artifacts differ')
    save('upload-retry01', {'sha256': actual, 'runningServicesChanged': False})
    return {'uploadedAndVerified': True, 'runningServicesChanged': False}


def remote(mode):
    reply = run([*SSH, 'python3 -I ' + TARGET + '/hourly_check_in_release_remote.py ' + mode], mode, 360)
    value = json.loads(reply)
    save(mode, value)
    return value


if __name__ == '__main__':
    os.umask(0o077)
    actions = {'build': build, 'export': export, 'upload': upload}
    mode = sys.argv[1]
    print(json.dumps(actions[mode]() if mode in actions else remote(mode)))
