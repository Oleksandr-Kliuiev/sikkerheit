"""Package an already published service, portal, SBOM and per-file hashes without network or deployment."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sbom import ROOT, encode, inventory

REQUIRED = ('Sikkerheit.Host.dll', 'Sikkerheit.Host.deps.json', 'Sikkerheit.Host.runtimeconfig.json',
            'appsettings.json', 'wwwroot/index.html')


def package(publish, output, root=ROOT):
    publish, output, root = Path(publish).resolve(), Path(output).resolve(), Path(root).resolve()
    if output.is_relative_to(publish):
        raise ValueError('Output must be outside the publish directory')
    files = sorted(path for path in publish.rglob('*') if path.is_file())
    if any(path.is_symlink() for path in publish.rglob('*')):
        raise ValueError('Published payload contains symbolic links')
    payload = {path.relative_to(publish).as_posix(): path.read_bytes() for path in files}
    for name in REQUIRED:
        if name not in payload:
            raise ValueError('Required published file is missing: ' + name)
    if not any(name.startswith('wwwroot/assets/') and name.endswith('.js') for name in payload):
        raise ValueError('Portal JavaScript assets are missing')
    for name in payload:
        parts = Path(name).parts
        if any(part.startswith('.') for part in parts) or name.lower().endswith(('.pfx', '.pem', '.key', '.env')):
            raise ValueError('Private or hidden file in payload: ' + name)
        if Path(name).name.startswith('appsettings.') and Path(name).name != 'appsettings.json':
            raise ValueError('Environment-specific configuration in payload: ' + name)
    if 'sbom.cdx.json' in payload or 'artifact-manifest.json' in payload:
        raise ValueError('Generated release metadata already exists in publish directory')
    payload['sbom.cdx.json'] = encode(inventory(root, 'service'))
    manifest = {'schemaVersion': 1, 'kind': 'sikkerheit-service',
                'files': [{'path': name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
                          for name, data in sorted(payload.items())]}
    payload['artifact-manifest.json'] = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    # Never silently replace a candidate that the owner may already have reviewed.
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(payload.items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() is not None:
            raise ValueError('ZIP integrity check failed')
    return {'archive': str(output), 'files': len(payload), 'sha256': hashlib.sha256(output.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--publish', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        result = package(args.publish, args.output)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        parser.exit(1, f'Service packaging failed: {error}\n')


if __name__ == '__main__':
    main()
