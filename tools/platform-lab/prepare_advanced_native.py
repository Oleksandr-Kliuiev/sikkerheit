"""Freeze current agent sources and build offline self-contained native lab payloads. Does not connect or install."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[2]
DOTNET = shutil.which('dotnet') or str(Path.home() / '.dotnet/dotnet')
FOLDERS = ['src/Agent/Sikkerheit.Agent', 'src/Agent/Sikkerheit.Agent.Collectors', 'src/Sikkerheit.Contracts',
           'development-package/specs', 'development-package/examples', 'tools/platform-lab/NativeProbe',
           'tools/platform-lab/FaultProbe', 'tests/Sikkerheit.Agent.Tests', 'tools/macos/NetworkLab']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(output, rids):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = output / 'source'
    for name in FOLDERS:
        shutil.copytree(ROOT / name, source / name, ignore=shutil.ignore_patterns('bin', 'obj', '.DS_Store'))
    for name in ['Directory.Build.props', 'Directory.Packages.props', 'global.json', 'Sikkerheit.slnx']:
        shutil.copyfile(ROOT / name, source / name)
    helpers = {}
    for name in ['Run-StorageFaults.ps1', 'mac_root_collect.py', 'FirewallReference.ps1']:
        shutil.copyfile(ROOT / 'tools/platform-lab' / name, output / name)
        helpers[name] = digest(output / name)
    (source / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    files = {p.relative_to(source).as_posix(): digest(p) for p in source.rglob('*') if p.is_file()}
    (output / 'source-manifest.json').write_text(json.dumps({'files': files, 'helpers': helpers}, indent=2) + '\n')
    for rid in rids:
        payload = output / rid
        projects = ['tools/platform-lab/FaultProbe/FaultProbe.csproj', 'tools/platform-lab/NativeProbe/NativeProbe.csproj']
        if rid.startswith('win-'):
            projects.append('tests/Sikkerheit.Agent.Tests/Sikkerheit.Agent.Tests.csproj')
        for index, project in enumerate(projects):
            command = [DOTNET, 'publish', str(source / project), '-c', 'Release', '-r', rid, '--self-contained', 'true',
                       '-p:UseAppHost=true', '-p:RuntimeIdentifiers=' + rid, '-p:NuGetLockFilePath=obj/advanced.lock.json',
                       '-p:NuGetAudit=false', '--configfile', str(source / 'NuGet.Config'), '--disable-build-servers',
                       '-p:UseSharedCompilation=false', '-m:1', '-o', str(payload), '-v:q', '--nologo']
            with (output / f'{rid}-{index}.log').open('w') as log:
                subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=300)
        if any(p.is_symlink() for p in payload.rglob('*')):
            raise ValueError('Payload contains a symlink')
        if rid.startswith('win-'):
            shutil.copyfile(output / 'FirewallReference.ps1', payload / 'FirewallReference.ps1')
        files = {p.relative_to(payload).as_posix(): digest(p) for p in payload.rglob('*') if p.is_file()}
        # Root launcher explicitly opts into these executable names; all three are the frozen source artifacts.
        (payload / 'payload-manifest.json').write_text(json.dumps({'rid': rid, 'files': files}, indent=2) + '\n')
        if rid.startswith('osx-'):
            for name in ('Sikkerheit.FaultProbe', 'Sikkerheit.NativeProbe'):
                (payload / name).chmod(0o700)
        archive = output / (rid + '.zip')
        with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED, compresslevel=5) as bundle:
            for p in payload.rglob('*'):
                if p.is_file(): bundle.write(p, p.relative_to(payload))
        (output / (rid + '.sha256')).write_text(digest(archive) + '  ' + archive.name + '\n')
        print('Prepared ' + rid, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--rids', nargs='+', choices=['win-x64', 'win-arm64', 'osx-arm64', 'osx-x64'], required=True)
    args = parser.parse_args()
    prepare(args.output.resolve(), args.rids)


if __name__ == '__main__':
    main()
