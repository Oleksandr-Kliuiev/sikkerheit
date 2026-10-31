"""Prepare a new offline scanner build context from exact wheel locks and local adapter sources."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(wheels, architecture, output):
    manifest_path = ROOT / 'locks' / ('licenses-' + architecture + '.json')
    manifest = json.loads(manifest_path.read_text())
    if manifest['platform'] != 'linux/' + architecture:
        raise ValueError('platform_mismatch')
    for package in manifest['packages']:
        filename = package['wheel']
        if Path(filename).name != filename or not filename.endswith('.whl') or sha(wheels / filename) != package['sha256']:
            raise ValueError('wheel_digest_mismatch')
    output.mkdir(parents=True, exist_ok=False)
    sources = [ROOT / 'Checkdmarc.Dockerfile', manifest_path,
               ROOT / 'locks' / ('requirements-' + architecture + '.lock')]
    sources += sorted((ROOT / 'dns_adapter').glob('*.py')) + sorted((ROOT / 'notices').glob('*.txt'))
    for source in sources:
        if source.is_symlink():
            raise ValueError('symlink_source')
        target = output / source.relative_to(ROOT)
        target.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(source, target)
    destination = output / ('wheels-' + architecture); destination.mkdir()
    for package in manifest['packages']:
        shutil.copyfile(wheels / package['wheel'], destination / package['wheel'])
    metadata = {'schemaVersion': 'sikkerheit-scanner-build-v1', 'platform': manifest['platform'],
                'baseImage': manifest['baseImage'], 'sources': {str(p.relative_to(ROOT)): sha(p) for p in sources}}
    (output / 'build-inputs.json').write_text(json.dumps(metadata, indent=2) + '\n')
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wheels', type=Path, required=True)
    parser.add_argument('--architecture', choices=('arm64', 'amd64'), required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.wheels, args.architecture, args.output)
    print(json.dumps({'platform': result['platform'], 'sourceFiles': len(result['sources']), 'output': str(args.output)}))


if __name__ == '__main__':
    main()
