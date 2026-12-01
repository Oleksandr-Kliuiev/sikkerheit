"""Freeze the committed portal, build a static-only child of candidate07, and deploy the reviewed candidate08 plan."""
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
WORK = ROOT / '.dev/portal-ux-release-20261025'
TARGET = '/srv/sikkerheit-test-artifacts/portal-ux-20261025'
BASE = 'sikkerheit-vps:portal-v1-20261025-candidate07'
BASE_ID = 'sha256:28ae7de6f87a165103ed3b8f268e270cfa58a806ae87f0763a0a5a2f02fdfdbe'
TAG = 'sikkerheit-vps:portal-ux-20261025-candidate08'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']
NODE = '/Users/oleksandr/.local/opt/node24/bin/node'
HELPERS = ['portal_ux_release_remote.py', 'portal_ux_state.py']


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(name, value):
    with (WORK / (name + '.json')).open('x') as output:
        json.dump(value, output, indent=2)
        output.write('\n')


def run(args, phase, cwd=ROOT, timeout=180):
    result = subprocess.run(args, capture_output=True, cwd=cwd, timeout=timeout)
    (WORK / (phase + '.stdout.private')).write_bytes(result.stdout)
    (WORK / (phase + '.stderr.private')).write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError('Failed ' + phase + '; inspect private evidence')
    return result.stdout


def source():
    if run(['git', 'branch', '--show-current'], 'branch').decode().strip() != 'main':
        raise RuntimeError('Build must come from main')
    if run(['git', 'status', '--porcelain', '--', 'src/Portal'], 'portal-status').strip():
        raise RuntimeError('Commit the portal before freezing it')
    guarded = ['src/Agent', 'src/Sikkerheit.Host', 'src/Sikkerheit.Contracts', 'Directory.Packages.props']
    if run(['git', 'diff', '--name-only', 'fccfceb', 'HEAD', '--', *guarded], 'backend-status').strip():
        raise RuntimeError('Static-only release must preserve backend, agent and dependency sources')
    commit = run(['git', 'rev-parse', 'HEAD'], 'git-head').decode().strip()
    archive = run(['git', 'archive', '--format=tar', 'HEAD', 'src/Portal',
                   'development-package/specs/openapi.json'], 'portal-archive')
    (WORK / 'portal-source.tar').write_bytes(archive)
    destination = WORK / 'source'
    destination.mkdir()
    with tarfile.open(WORK / 'portal-source.tar') as bundle:
        if any(not (item.isdir() or item.isfile()) or Path(item.name).is_absolute() or '..' in Path(item.name).parts
               for item in bundle.getmembers()):
            raise RuntimeError('Unexpected source archive member')
        bundle.extractall(destination, filter='data')
    portal = destination / 'src/Portal'
    (portal / 'node_modules').symlink_to(ROOT / 'src/Portal/node_modules', target_is_directory=True)
    save('source', {'gitCommit': commit, 'committedPortal': True, 'backendAndAgentUnchanged': True,
                    'sha256': sha(WORK / 'portal-source.tar')})
    return {'frozen': True, 'gitCommit': commit, 'backendAndAgentUnchanged': True}


def build():
    portal = WORK / 'source/src/Portal'
    modules = portal / 'node_modules'
    for phase, args in [('typecheck', ['typescript/bin/tsc', '--noEmit']),
                        ('lint', ['eslint/bin/eslint.js', '.', '--max-warnings', '0']),
                        ('frontend-tests', ['vitest/vitest.mjs', 'run']),
                        ('portal-build', ['vite/bin/vite.js', 'build'])]:
        run([NODE, str(modules / args[0]), *args[1:]], phase, portal)
    image = json.loads(run(['docker', 'image', 'inspect', BASE], 'base-inspect'))[0]
    if image['Id'] != BASE_ID or image['Architecture'] != 'amd64':
        raise RuntimeError('Unexpected local base image')
    context = WORK / 'image'
    context.mkdir()
    shutil.copytree(WORK / 'source/src/Sikkerheit.Host/wwwroot', context / 'wwwroot')
    (context / 'Dockerfile').write_text('FROM ' + BASE + '\nUSER 0\nRUN rm -rf /app/wwwroot\n'
                                      'COPY --chmod=0555 wwwroot/ /app/wwwroot/\nUSER 1654:1654\n')
    run(['docker', 'build', '--network=none', '--pull=false', '--platform=linux/amd64', '-t', TAG, str(context)], 'image-build')
    built = json.loads(run(['docker', 'image', 'inspect', TAG], 'image-inspect'))[0]
    if built['RootFS']['Layers'][:len(image['RootFS']['Layers'])] != image['RootFS']['Layers'] or built['Config'] != image['Config']:
        raise RuntimeError('Base layers or runtime configuration changed')
    paths = ['Sikkerheit.Host.dll', 'Sikkerheit.Contracts.dll']
    raw = run(['docker', 'run', '--rm', '--network=none', '--entrypoint', 'sha256sum', TAG,
               *('/app/' + name for name in paths)], 'assembly-proof')
    assemblies = {line.split(None, 1)[1].removeprefix('/app/'): line.split(None, 1)[0] for line in raw.decode().splitlines()}
    if assemblies != {'Sikkerheit.Host.dll': 'd08724d5c412cc2c5f0d00288efe451a86228e2e6ba09fc1cfa5bb9db9ad2525',
                      'Sikkerheit.Contracts.dll': '5a321f2a66ceaa3f4ba51bbeaf0f5604133cce147f235cfcb844bf676d8f5599'}:
        raise RuntimeError('Backend assemblies differ from candidate07')
    migrations = [{'name': path.name, 'sha256': sha(path)} for path in sorted((ROOT / 'src/Sikkerheit.Host/Data/Migrations').glob('*.sql'))]
    files = {path.relative_to(context / 'wwwroot').as_posix(): sha(path) for path in (context / 'wwwroot').rglob('*') if path.is_file()}
    identity = {'image': TAG, 'imageId': built['Id'], 'previousImageId': BASE_ID, 'staticOnly': True,
                'gitCommit': json.loads((WORK / 'source.json').read_text())['gitCommit'],
                'assemblies': assemblies, 'migrations': migrations, 'portalFiles': files}
    save('image', identity)
    return {'built': True, 'image': built['Id'], 'portalFiles': len(files), 'backendAssembliesUnchanged': True}


def export():
    destination = WORK / 'image-candidate.tar.gz'
    with destination.open('xb') as output, gzip.GzipFile(fileobj=output, mode='wb', filename='', mtime=0) as zipped:
        process = subprocess.Popen(['docker', 'save', TAG], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        while chunk := process.stdout.read(1024 * 1024):
            zipped.write(chunk)
        errors = process.stderr.read()
        if process.wait():
            raise RuntimeError('Image export failed: ' + errors.decode()[:100])
    identity = json.loads((WORK / 'image.json').read_text())
    identity['artifacts'] = {name: sha(WORK / name) for name in ['image-candidate.tar.gz', 'portal-source.tar']}
    save('identity', identity)
    with tarfile.open(WORK / 'deployment.tar', 'x') as archive:
        for name in ['identity.json', 'image-candidate.tar.gz', 'portal-source.tar']:
            archive.add(WORK / name, arcname=name, recursive=False)
    save('bundle', {'sha256': sha(WORK / 'deployment.tar'), 'bytes': (WORK / 'deployment.tar').stat().st_size})
    return {'exported': True, 'sha256': sha(WORK / 'deployment.tar')}


def upload():
    run([*SSH, 'umask 077; mkdir ' + TARGET], 'create-target')
    paths = [WORK / 'deployment.tar', *(ROOT / 'tools/pilot' / name for name in HELPERS)]
    run(['scp', '-q', *(str(path) for path in paths), 'vardahei-vps:' + TARGET + '/'], 'upload', timeout=300)
    reply = run([*SSH, 'sha256sum ' + ' '.join(TARGET + '/' + path.name for path in paths)], 'upload-proof').decode()
    actual = {Path(line.split(None, 1)[1]).name: line.split(None, 1)[0] for line in reply.splitlines()}
    if actual != {path.name: sha(path) for path in paths}:
        raise RuntimeError('Uploaded artifacts differ')
    save('upload', {'sha256': actual, 'runningServicesChanged': False})
    return {'uploadedAndVerified': True, 'runningServicesChanged': False}


def remote(mode):
    reply = run([*SSH, 'python3 -I ' + TARGET + '/portal_ux_release_remote.py ' + mode], mode, timeout=360)
    value = json.loads(reply)
    save(mode, value)
    return value


if __name__ == '__main__':
    os.umask(0o077)
    WORK.mkdir(mode=0o700, parents=True, exist_ok=True)
    actions = {'source': source, 'build': build, 'export': export, 'upload': upload}
    mode = sys.argv[1]
    print(json.dumps(actions[mode]() if mode in actions else remote(mode)))
