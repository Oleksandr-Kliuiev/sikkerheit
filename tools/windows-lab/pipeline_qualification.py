"""Freeze public lab inputs and execute bounded checks without production credentials or shared build outputs."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/windows-pipeline-20261022'
SOURCE = WORK / 'source'
DOTNET = str(Path.home() / '.dotnet/dotnet')
SKIP = {'bin', 'obj', 'node_modules', '.dev', '.git', 'wwwroot', 'out', '__pycache__'}
PREFIXES = ('src/Sikkerheit.Host/', 'src/Sikkerheit.Contracts/', 'src/Agent/', 'tests/',
            'development-package/specs/', 'development-package/examples/', 'tools/windows-lab/',
            'tools/rmm/', 'infra/vps/')
TOP = {'Directory.Build.props', 'Directory.Packages.props', 'global.json', 'Sikkerheit.slnx'}


def save(name, value):
    with (WORK / (name + '.json')).open('x') as output:
        json.dump(value, output, indent=2)


def command(args, phase, *, environment=None, timeout=600):
    phase += '-' + str(time.time_ns())
    started = time.monotonic()
    with (WORK / (phase + '.stdout.private')).open('xb') as out, (WORK / (phase + '.stderr.private')).open('xb') as err:
        result = subprocess.run(args, cwd=SOURCE, env=environment, stdout=out, stderr=err, timeout=timeout)
    save(phase, {'exitCode': result.returncode, 'elapsedSeconds': time.monotonic() - started})
    if result.returncode:
        raise ValueError('phase_failed_' + phase)
    print(json.dumps({'phase': phase, 'passed': True}), flush=True)


def freeze():
    SOURCE.mkdir(mode=0o700)
    names = subprocess.check_output(['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], cwd=ROOT).decode().split('\0')
    hashes = {}
    for name in sorted(set(names)):
        if not name or name not in TOP and not name.startswith(PREFIXES):
            continue
        path = ROOT / name
        if SKIP.intersection(Path(name).parts) or not path.is_file():
            continue
        if path.is_symlink() or path.suffix.lower() in {'.key', '.pfx', '.pem', '.env', '.password'}:
            raise ValueError('unsafe_input_' + name)
        data = path.read_bytes()
        target = SOURCE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    (SOURCE / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    save('frozen-source', {'at': datetime.now(timezone.utc).isoformat(), 'hashes': hashes,
                         'productionDeployment': False, 'externalPackageSources': False})
    print(json.dumps({'frozenFiles': len(hashes)}))


def build(kind):
    name = {'agent': 'Sikkerheit.Agent.Tests', 'integration': 'Sikkerheit.IntegrationTests',
            'contracts': 'Sikkerheit.ContractTests'}[kind]
    project = SOURCE / 'tests' / name / (name + '.csproj')
    command([DOTNET, 'restore', str(project), '--locked-mode', '--configfile', str(SOURCE / 'NuGet.Config'),
             '--disable-build-servers', '-m:1'], kind + '-restore')
    command([DOTNET, 'build', str(project), '--no-restore', '--disable-build-servers', '-m:1', '-v:q'], kind + '-build')


def publish():
    project = SOURCE / 'tests/Sikkerheit.Agent.Tests/Sikkerheit.Agent.Tests.csproj'
    for directory in [project.parent, SOURCE / 'src/Agent/Sikkerheit.Agent',
                      SOURCE / 'src/Agent/Sikkerheit.Agent.Collectors', SOURCE / 'src/Sikkerheit.Contracts']:
        lock = directory / 'obj/pipeline-publish.lock.json'
        lock.parent.mkdir(exist_ok=True)
        if not lock.exists():
            lock.write_bytes((directory / 'packages.lock.json').read_bytes())
    command([DOTNET, 'publish', str(project), '-c', 'Release', '-r', 'win-arm64', '--self-contained', 'true',
             '-p:NuGetLockFilePath=obj/pipeline-publish.lock.json', '-p:RestoreLockedMode=false',
             '--configfile', str(SOURCE / 'NuGet.Config'),
             '--disable-build-servers', '-m:1', '-o', str(WORK / 'native-tests')], 'native-publish')


def tests(kind, classes, extra_environment=None):
    name = {'agent': 'Sikkerheit.Agent.Tests', 'integration': 'Sikkerheit.IntegrationTests',
            'contracts': 'Sikkerheit.ContractTests'}[kind]
    assembly = SOURCE / 'tests' / name / 'bin/Debug/net10.0' / (name + '.dll')
    result = WORK / ('tests-' + kind + '-' + str(time.time_ns()) + '.xml')
    filters = [arg for cls in classes for arg in ['-class', '*.' + cls]]
    environment = dict(os.environ)
    environment.update(extra_environment or {})
    command([DOTNET, str(assembly), '-noColor', '-parallelMode', 'none', '-maxThreads', '1',
             *filters, '-result-xml', str(result)], kind + '-tests', environment=environment, timeout=1200)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['freeze', 'build', 'publish', 'tests'])
    parser.add_argument('--kind', choices=['agent', 'integration', 'contracts'])
    parser.add_argument('--class', dest='classes', action='append', default=[])
    args = parser.parse_args()
    WORK.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.mode == 'freeze': freeze()
    elif args.mode == 'build': build(args.kind)
    elif args.mode == 'publish': publish()
    else: tests(args.kind, args.classes)
