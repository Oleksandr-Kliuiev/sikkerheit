"""Freeze a private native Host tool source tree. RID restore/publish must never rewrite shared source locks."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[2]


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def locks():
    return {str(path.relative_to(ROOT)): sha(path) for base in ('src', 'tests', 'tools')
            for path in sorted((ROOT / base).rglob('packages.lock.json')) if not {'bin', 'obj', 'node_modules'} & set(path.parts)}


def prepare(output):
    if output.exists(): raise ValueError('fresh_private_source_required')
    output.mkdir(mode=0o700, parents=True)
    selected = []
    for name in ('src/Sikkerheit.Host', 'src/Sikkerheit.Contracts', 'development-package/specs', 'tools/external_checks/TransportHostProbe'):
        selected += [path for path in (ROOT / name).rglob('*') if path.is_file()
                     and not {'bin', 'obj', '__pycache__'} & set(path.relative_to(ROOT / name).parts)]
    selected += [ROOT / name for name in ('Directory.Build.props', 'Directory.Packages.props', 'global.json', 'Sikkerheit.slnx')]
    manifest = {}
    for path in sorted(selected):
        if path.is_symlink(): raise ValueError('regular_source_required')
        relative = path.relative_to(ROOT); target = output / relative; target.parent.mkdir(parents=True, exist_ok=True)
        before = sha(path); shutil.copyfile(path, target)
        if sha(target) != before or sha(path) != before: raise ValueError('source_changed_during_copy')
        manifest[str(relative)] = before
    if any(sha(ROOT / name) != digest for name, digest in manifest.items()): raise ValueError('source_changed_during_freeze')
    (output / 'source-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    (output / 'root-locks.json').write_text(json.dumps(locks(), indent=2) + '\n')
    (output / 'NuGet.offline.config').write_text('<configuration><packageSources><clear /></packageSources></configuration>\n')
    return len(manifest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path); parser.add_argument('--check-locks', type=Path)
    args = parser.parse_args()
    if args.check_locks:
        if json.loads(args.check_locks.read_text()) != locks(): raise SystemExit('shared_source_locks_changed')
        print(json.dumps({'sharedLocksUnchanged': True}))
    else:
        if args.output is None: parser.error('--output is required for a new private source')
        print(json.dumps({'sourceFiles': prepare(args.output), 'privateSource': str(args.output)}))
