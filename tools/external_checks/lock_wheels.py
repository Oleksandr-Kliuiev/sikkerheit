"""Create offline, hash-enforced wheel locks and a license manifest; never fetch or execute a wheel."""
import argparse
from email.parser import BytesParser
import hashlib
import json
from pathlib import Path
import re
import zipfile

BASE = 'docker.io/library/python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f'
TOOL = ('checkdmarc', '6.0.4', '5b17606aea365bbc52498b3e1c2705d3fdcd6ef5c8952b7fcab3bd61dc428bc2')
NOTICES = {'dnspython': ('dnspython-2.9.0-ISC.txt', 'c3ea3ff5654b329c19d3bc5f7481af623c3dded4a6145585499f843ad3d741cd',
                        'https://raw.githubusercontent.com/rthalley/dnspython/v2.9.0/LICENSE')}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def lock(directory, architecture):
    packages = []
    for path in sorted(directory.glob('*.whl')):
        raw = path.read_bytes()
        if len(raw) > 64 * 1024 * 1024:
            raise ValueError('wheel_too_large')
        with zipfile.ZipFile(path) as archive:
            entries = [name for name in archive.namelist() if name.endswith('.dist-info/METADATA')]
            if len(entries) != 1:
                raise ValueError('invalid_metadata_count')
            metadata = BytesParser().parsebytes(archive.read(entries[0]))
            name, version = metadata['Name'], metadata['Version']
            if not name or not version or not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or not re.fullmatch(r'[A-Za-z0-9_.+!-]+', version):
                raise ValueError('invalid_identity')
            licenses = [n for n in archive.namelist() if '.dist-info/' in n and ('license' in n.lower() or 'copying' in n.lower() or 'notice' in n.lower())]
            files = [{'path': n, 'sha256': digest(archive.read(n))} for n in sorted(licenses) if not n.endswith('/')]
            packages.append({'name': re.sub(r'[-_.]+', '-', name).lower(), 'version': version, 'wheel': path.name,
                'sha256': digest(raw), 'licenseExpression': metadata['License-Expression'],
                'legacyLicense': metadata['License'], 'licenseClassifiers': [c for c in metadata.get_all('Classifier', []) if c.startswith('License ::')],
                'licenseFiles': files, 'projectUrls': metadata.get_all('Project-URL', [])})
            package = packages[-1]
            if not files:
                notice = NOTICES.get(package['name'])
                if notice is None or digest((Path(__file__).parent / 'notices' / notice[0]).read_bytes()) != notice[1]:
                    raise ValueError('missing_verified_license_notice')
                package['supplementalNotice'] = {'path': 'notices/' + notice[0], 'sha256': notice[1], 'source': notice[2]}
    if not packages or len({p['name'] for p in packages}) != len(packages):
        raise ValueError('empty_or_duplicate_packages')
    tool = next(p for p in packages if p['name'] == TOOL[0])
    if (tool['version'], tool['sha256']) != TOOL[1:]:
        raise ValueError('tool_digest_mismatch')
    return {'schemaVersion': 'sikkerheit-wheel-lock-v1', 'baseImage': BASE, 'platform': 'linux/' + architecture,
            'python': '3.13', 'packages': sorted(packages, key=lambda p: p['name'])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wheels', type=Path, required=True)
    parser.add_argument('--architecture', choices=('arm64', 'amd64'), required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    manifest = lock(args.wheels, args.architecture)
    args.output.mkdir(parents=True, exist_ok=True)
    text = '# Generated from reviewed wheel artifacts; install offline with --require-hashes --only-binary=:all:.\n'
    text += '\n'.join(p['name'] + '==' + p['version'] + ' --hash=sha256:' + p['sha256'] for p in manifest['packages']) + '\n'
    documents = {'requirements-' + args.architecture + '.lock': text,
                 'licenses-' + args.architecture + '.json': json.dumps(manifest, ensure_ascii=False, indent=2) + '\n'}
    for name, content in documents.items():
        target = args.output / name
        if args.check:
            if not target.is_file() or target.read_text() != content:
                raise ValueError('stale_lock_or_license_manifest')
        else:
            target.write_text(content)
    print(json.dumps({'platform': manifest['platform'], 'packages': len(manifest['packages'])}))


if __name__ == '__main__':
    main()
