#!/usr/bin/env python3
"""Build a lab-only two-file runtime patch against the target's pinned, existing libraries. Never installs it."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(references, old_deps, output, version):
    assert not output.exists(), 'Output must be new'
    output.mkdir(parents=True, mode=0o700)
    source = output / 'source'
    shutil.copytree(ROOT / 'src/Agent/Sikkerheit.Agent', source,
                    ignore=shutil.ignore_patterns('bin', 'obj', '*.csproj', 'packages.lock.json'))
    project = ET.Element('Project', Sdk='Microsoft.NET.Sdk')
    properties = ET.SubElement(project, 'PropertyGroup')
    for name, value in {'TargetFramework': 'net10.0', 'AssemblyName': 'Sikkerheit.Agent', 'OutputType': 'Exe', 'UseAppHost': 'false',
        'RootNamespace': 'Sikkerheit.Agent', 'Version': version, 'EnableDefaultCompileItems': 'false',
        'Nullable': 'enable', 'ImplicitUsings': 'enable', 'TreatWarningsAsErrors': 'true',
        'InvariantGlobalization': 'true', 'RestorePackagesWithLockFile': 'false'}.items():
        ET.SubElement(properties, name).text = value
    items = ET.SubElement(project, 'ItemGroup')
    ET.SubElement(items, 'Compile', Include='source/**/*.cs')
    ET.SubElement(items, 'InternalsVisibleTo', Include='Sikkerheit.Agent.Tests')
    pins = {}
    for path in sorted(references.glob('*.dll')):
        assert path.is_file() and not path.is_symlink() and path.stem != 'Sikkerheit.Agent'
        reference = ET.SubElement(items, 'Reference', Include=path.stem)
        ET.SubElement(reference, 'HintPath').text = str(path.resolve())
        ET.SubElement(reference, 'Private').text = 'false'
        pins[path.name] = sha(path)
    assert {'Sikkerheit.Contracts.dll', 'Sikkerheit.Agent.Collectors.dll', 'Sikkerheit.Agent.Status.dll'} <= pins.keys()
    ET.ElementTree(project).write(output / 'Patch.csproj', encoding='unicode')
    (output / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    dotnet = str(Path.home() / '.dotnet/dotnet')
    subprocess.run([dotnet, 'build', str(output / 'Patch.csproj'), '-c', 'Release',
        '--configfile', str(output / 'NuGet.Config'), '--disable-build-servers', '-m:1', '-v:q'], check=True)
    payload = output / 'payload'; payload.mkdir()
    shutil.copyfile(output / 'bin/Release/net10.0/Sikkerheit.Agent.dll', payload / 'Sikkerheit.Agent.dll')
    # Only the entry assembly version changes in deps; every existing dependency and runtime entry stays exact.
    deps = json.loads(old_deps.read_text())
    old = next(k for k in deps['libraries'] if k.startswith('Sikkerheit.Agent/'))
    new = 'Sikkerheit.Agent/' + version
    deps['libraries'][new] = deps['libraries'].pop(old)
    for target in deps['targets'].values():
        if old in target:
            entry = target.pop(old)
            for values in entry.get('runtime', {}).values():
                if 'assemblyVersion' in values: values['assemblyVersion'] = version + '.0'
                if 'fileVersion' in values: values['fileVersion'] = version + '.0'
            target[new] = entry
    (payload / 'Sikkerheit.Agent.deps.json').write_text(json.dumps(deps, indent=2) + '\n')
    manifest = {'kind': 'mac-mini-local-verification-lab-patch', 'version': version,
        'previousDepsSha256': sha(old_deps), 'referenceSha256': pins,
        'sourceSha256': {p.relative_to(source).as_posix(): sha(p) for p in sorted(source.rglob('*.cs'))},
        'files': {p.name: sha(p) for p in sorted(payload.iterdir())},
        'changesExistingConfiguration': False, 'changesKeysOrStateDatabase': False,
        'fleetQualified': False, 'updatesPkgReceipt': False}
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps({'built': True, 'version': version, 'files': manifest['files'], 'librariesReplaced': False}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--references', type=Path, required=True)
    parser.add_argument('--previous-deps', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--version', default='0.3.10')
    args = parser.parse_args()
    build(args.references.resolve(), args.previous_deps.resolve(), args.output.resolve(), args.version)
