"""Freeze selected public Docker build inputs from the working tree; no Git mutations or secrets."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = ('src/Sikkerheit.Host/', 'src/Sikkerheit.Contracts/', 'src/Portal/',
            'development-package/specs/', 'infra/vps/', 'tools/pilot/')
TOP = {'.dockerignore', 'global.json', 'Directory.Build.props', 'Directory.Packages.props'}
EXCLUDE = {'bin', 'obj', 'node_modules', 'wwwroot', '.dev', '.git'}


def prepare(destination):
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink() or any(p.is_symlink() for p in destination.parents):
        raise ValueError('Destination must be new and have no symlinks')
    names = subprocess.run(['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], cwd=ROOT,
                           check=True, capture_output=True).stdout.decode().split('\0')
    payload, manifest = {}, []
    for name in sorted(set(names)):
        if not name or name not in TOP and not name.startswith(PREFIXES):
            continue
        path = ROOT / name
        if any(part in EXCLUDE for part in Path(name).parts):
            continue
        if path.is_symlink() or path.suffix.lower() in ('.pfx', '.pem', '.key', '.password', '.env'):
            raise ValueError('Unsafe source file')
        if not path.is_file():  # tracked deletions are omitted
            continue
        data = path.read_bytes()
        if len(data) > 16 * 1024 * 1024:
            raise ValueError('Unexpectedly large source file')
        payload[name] = (data, 0o755 if path.stat().st_mode & 0o111 else 0o644)
        manifest.append({'path': name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    required = {'infra/vps/Dockerfile', 'src/Portal/package-lock.json', 'src/Sikkerheit.Host/packages.lock.json',
                'src/Sikkerheit.Contracts/packages.lock.json', 'development-package/specs/openapi.json'}
    if not required.issubset(payload):
        raise ValueError('Missing Docker build inputs')
    git_head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    document = {'kind': 'working-tree-service-source', 'gitBase': git_head, 'isCommittedRelease': False,
                'containsSecrets': False, 'files': manifest}
    metadata = (json.dumps(document, indent=2, sort_keys=True) + '\n').encode()
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as raw:
        with gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode='w') as archive:
                for name, (data, mode) in [*sorted(payload.items()), ('source-manifest.json', (metadata, 0o644))]:
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.mtime = len(data), mode, 0
                    archive.addfile(info, io.BytesIO(data))
    return {'files': len(payload), 'sourceArchive': str(destination),
            'sha256': hashlib.sha256(destination.read_bytes()).hexdigest(),
            'manifestSha256': hashlib.sha256(metadata).hexdigest(), 'gitBase': git_head, 'deployed': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.output), indent=2))
