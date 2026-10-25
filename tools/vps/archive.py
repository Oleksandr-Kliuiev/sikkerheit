"""Private, authenticated-restic payloads: reject links/traversal and verify a complete file manifest."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile

PAYLOAD_DIRECTORIES = ('config', 'runtime-secrets', 'maintenance-secrets', 'db-secrets', 'certificates',
                       'files', 'dataprotection', 'offline-material')


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def files(root):
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('Backup payload contains a symbolic link')
        if path.is_file():
            yield path
        elif not path.is_dir():
            raise ValueError('Backup payload contains a special file')


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def copy_payload(root, target):
    for name in PAYLOAD_DIRECTORIES:
        source = root / name
        if not source.is_dir() or source.is_symlink():
            raise ValueError('Missing or unsafe installation directory: ' + name)
        list(files(source))  # Refuse links before copytree can follow one.
        shutil.copytree(source, target / name, symlinks=False)


def manifest(root, metadata):
    data = {'format': 'sikkerheit-vps-backup', 'version': 1, **metadata,
            'files': {str(p.relative_to(root)): sha256(p) for p in files(root) if p != root / 'manifest.json'}}
    (root / 'manifest.json').write_text(json.dumps(data, indent=2) + '\n')
    return data


def verify(root):
    value = json.loads((root / 'manifest.json').read_text())
    if value.get('format') != 'sikkerheit-vps-backup' or value.get('version') != 1:
        raise ValueError('Unknown backup manifest')
    actual = {str(p.relative_to(root)): sha256(p) for p in files(root) if p != root / 'manifest.json'}
    if actual != value.get('files') or 'database.dump' not in actual:
        raise ValueError('Backup payload is missing, changed or contains unlisted files')
    return value


def extract(archive, target):
    if target.exists():
        raise ValueError('Restore target must not exist; existing installations are never overwritten')
    private_directory(target)
    seen = set()
    with tarfile.open(archive, 'r:') as source:
        for item in source:
            name = PurePosixPath(item.name)
            if name.is_absolute() or '..' in name.parts or not (item.isdir() or item.isfile()):
                raise ValueError('Unsafe path or special file in backup archive')
            if str(name) in ('', '.'):
                continue
            if name in seen:
                raise ValueError('Duplicate path in backup archive')
            seen.add(name)
            path = target.joinpath(*name.parts)
            if item.isdir():
                private_directory(path)
            else:
                private_directory(path.parent)
                with source.extractfile(item) as data, path.open('xb') as output:
                    os.chmod(path, 0o600)
                    shutil.copyfileobj(data, output)
    return verify(target)
