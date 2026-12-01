"""Fresh Nuclei qualification context from pinned official artifacts. Does not execute scanner or deploy."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from nuclei_adapter.registry import InvalidNucleiInput, decode, load, regular

ROOT = Path(__file__).resolve().parent


def prepare(archive, output):
    archive, output = Path(archive), Path(output)
    lock = decode(regular(ROOT / 'nuclei_source_lock.json', 32768))
    registry = load()
    engine = lock['engine']
    if lock['qualificationOnly'] is not True or lock['productionEnabled'] is not False \
            or engine['repository'] != 'projectdiscovery/nuclei' or engine['version'] != '3.11.1' \
            or engine['commit'] != 'a8c88feb4a1c8e961b7902534ce3af97e9d524a4' \
            or engine['binarySha256'] != registry['engine']['sha256']:
        raise InvalidNucleiInput('invalid_nuclei_source_lock')
    for name, expected in lock['upstreamTemplates']['files'].items():
        if '/' in name or '\\' in name or hashlib.sha256(regular(ROOT / 'nuclei_adapter' / 'upstream' / name)).hexdigest() != expected:
            raise InvalidNucleiInput('upstream_template_hash_mismatch')
    for name, expected in (('nuclei-MIT.txt', engine['licenseSha256']),
                           ('templates-MIT.txt', lock['upstreamTemplates']['licenseSha256'])):
        if hashlib.sha256(regular(ROOT / 'nuclei_adapter' / 'notices' / name)).hexdigest() != expected:
            raise InvalidNucleiInput('nuclei_notice_hash_mismatch')
    raw = regular(archive, 128 * 1024 * 1024)
    if len(raw) != engine['bytes'] or hashlib.sha256(raw).hexdigest() != engine['sha256']:
        raise InvalidNucleiInput('nuclei_archive_hash_mismatch')
    if output.exists(): raise InvalidNucleiInput('fresh_nuclei_context_required')
    output.mkdir(parents=True, mode=0o700)
    with zipfile.ZipFile(archive) as content:
        members = [entry for entry in content.infolist() if entry.filename == 'nuclei']
        if len(members) != 1 or members[0].file_size > 256 * 1024 * 1024:
            raise InvalidNucleiInput('invalid_nuclei_archive')
        binary = content.read(members[0])
        if hashlib.sha256(binary).hexdigest() != engine['binarySha256'] \
                or binary[:6] != b'\x7fELF\x02\x01' or binary[18:20] != b'\x3e\x00':
            raise InvalidNucleiInput('invalid_nuclei_binary')
        license_bytes = content.read('LICENSE.md')
        if hashlib.sha256(license_bytes).hexdigest() != engine['licenseSha256']:
            raise InvalidNucleiInput('invalid_nuclei_license')
    (output / 'nuclei').write_bytes(binary); (output / 'nuclei').chmod(0o555)
    files = [p for p in (ROOT / 'nuclei_adapter').rglob('*') if p.is_file() and '__pycache__' not in p.parts]
    files += [ROOT / 'containers.py', *[p for p in (ROOT / 'transport_tunnel').glob('*.py')]]
    for source in files:
        if source.is_symlink(): raise InvalidNucleiInput('symlink_source_refused')
        relative = source.relative_to(ROOT)
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    dockerfile = output / 'Dockerfile'
    shutil.copyfile(ROOT / 'nuclei_adapter' / 'Scanner.Dockerfile', dockerfile)
    if dockerfile.read_text().splitlines()[0] != 'FROM ' + lock['baseImage']:
        raise InvalidNucleiInput('nuclei_base_image_mismatch')
    manifest = {'schemaVersion': 1, 'qualificationOnly': True, 'engine': engine,
                'rulesRevision': registry['rulesRevision'], 'baseImage': lock['baseImage'],
                'files': {str(p.relative_to(output)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in sorted(output.rglob('*')) if p.is_file()}}
    (output / 'build-inputs.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', required=True); parser.add_argument('--output', required=True)
    args = parser.parse_args()
    try:
        result = prepare(args.archive, args.output)
        print(json.dumps({'prepared': True, 'rulesRevision': result['rulesRevision'], 'files': len(result['files'])}))
        return 0
    except (ValueError, OSError, KeyError, zipfile.BadZipFile):
        print('nuclei_context_preparation_failed', file=sys.stderr)
        return 1


if __name__ == '__main__': raise SystemExit(main())
