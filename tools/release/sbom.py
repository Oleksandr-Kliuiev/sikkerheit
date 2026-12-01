"""Deterministic CycloneDX 1.6 inventory from committed lock files. No registry or credential access."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]


def digest(value, algorithm):
    decoded = base64.b64decode(value, validate=True)
    if len(decoded) != {'SHA-512': 64, 'SHA-256': 32}[algorithm]:
        raise ValueError('Lock file contains an invalid package digest')
    return {'alg': algorithm, 'content': decoded.hex()}


def inventory(root, scope='all', development=False):
    root = Path(root)
    groups = {'service': ['src/Sikkerheit.Host', 'src/Sikkerheit.Contracts'],
              'agent': ['src/Agent/Sikkerheit.Agent', 'src/Agent/Sikkerheit.Agent.Collectors']}
    paths = groups['service'] + groups['agent'] if scope == 'all' else groups[scope]
    locks = [root / path / 'packages.lock.json' for path in paths]
    if development:
        locks += sorted((root / 'tests').glob('*/packages.lock.json'))
    if scope != 'agent':
        locks.append(root / 'src/Portal/package-lock.json')
    components, sources = {}, []

    def add(ecosystem, name, version, hash_value, context):
        if not isinstance(version, str) or not version:
            raise ValueError('A dependency has no resolved version')
        package = f'pkg:{ecosystem}/{quote(name, safe="/")}@{quote(version, safe="")}'
        component = components.setdefault(package, {'type': 'library', 'bom-ref': package, 'purl': package,
                                                   'name': name, 'version': version, 'hashes': [], 'properties': []})
        if any(h['alg'] == hash_value['alg'] and h['content'] != hash_value['content'] for h in component['hashes']):
            raise ValueError('Conflicting integrity hashes for the same package version')
        if hash_value not in component['hashes']:
            component['hashes'].append(hash_value)
        prop = {'name': 'sikkerheit:lock-context', 'value': context}
        if prop not in component['properties']:
            component['properties'].append(prop)

    for path in sorted(locks):
        data = path.read_bytes()
        relative = path.relative_to(root).as_posix()
        sources.append({'name': 'sikkerheit:lock-sha256:' + relative, 'value': hashlib.sha256(data).hexdigest()})
        lock = json.loads(data)
        if path.name == 'packages.lock.json':
            if lock.get('version') not in (1, 2):
                raise ValueError('Unsupported NuGet lock version')
            for target, packages in sorted(lock['dependencies'].items()):
                for name, value in sorted(packages.items()):
                    if value['type'].lower() == 'project':
                        continue
                    add('nuget', name.lower(), value['resolved'], digest(value['contentHash'], 'SHA-512'), relative + ':' + target)
        else:
            if lock.get('lockfileVersion') != 3:
                raise ValueError('Unsupported npm lock version')
            for location, value in sorted(lock['packages'].items()):
                if not location or (value.get('dev', False) and not development):
                    continue
                if value.get('link') or 'node_modules/' not in location:
                    raise ValueError('Linked npm packages need an explicit inventory implementation')
                name = value.get('name') or location.rsplit('node_modules/', 1)[1]
                integrities = value.get('integrity', '').split()
                integrity = next((i for i in integrities if i.startswith('sha512-')), None)
                integrity = integrity or next((i for i in integrities if i.startswith('sha256-')), None)
                if integrity is None:
                    raise ValueError('npm dependency lacks a supported integrity hash')
                algorithm, content = integrity.split('-', 1)
                add('npm', name, value['version'], digest(content, 'SHA-512' if algorithm == 'sha512' else 'SHA-256'), relative + ':' + location)
    for component in components.values():
        component['hashes'].sort(key=lambda item: (item['alg'], item['content']))
        component['properties'].sort(key=lambda item: item['value'])
    return {'$schema': 'http://cyclonedx.org/schema/bom-1.6.schema.json', 'bomFormat': 'CycloneDX',
            'specVersion': '1.6', 'version': 1,
            'metadata': {'component': {'type': 'application', 'name': 'Sikkerheit', 'bom-ref': 'sikkerheit'},
                'properties': [{'name': 'sikkerheit:scope', 'value': scope},
                    {'name': 'sikkerheit:development-included', 'value': str(development).lower()},
                    {'name': 'sikkerheit:limitations', 'value': 'Lock-file inventory; no vulnerability scan, license assessment, platform runtime or binary analysis.'}, *sources]},
            'components': [components[key] for key in sorted(components)]}


def encode(bom):
    return (json.dumps(bom, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--scope', choices=['service', 'agent', 'all'], default='all')
    parser.add_argument('--include-development', action='store_true')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        bom = inventory(args.root, args.scope, args.include_development)
        if args.output.resolve().is_relative_to(args.root.resolve() / 'src') or args.output.resolve().is_relative_to(args.root.resolve() / 'tests'):
            raise ValueError('Write generated inventory outside source and test directories')
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(encode(bom))
        print(json.dumps({'output': str(args.output), 'components': len(bom['components']), 'scope': args.scope}))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f'SBOM generation failed: {error}\n')


if __name__ == '__main__':
    raise SystemExit(main())
