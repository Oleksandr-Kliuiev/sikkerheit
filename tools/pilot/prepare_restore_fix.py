"""Freeze the already qualified image and exactly one source change; no fresh application build."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

from deploy_restore_fix import ROOT, WORK, PREVIOUS_DR, private


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''): h.update(block)
    return h.hexdigest()


def prepare():
    tested = json.loads((PREVIOUS_DR / 'fixed-image-final.json').read_text())
    image = tested['imageId']
    tag = 'sikkerheit-vps:company-m365-pilot-20261022-candidate03'
    inspect = json.loads(subprocess.run(['docker', 'image', 'inspect', image], capture_output=True, check=True).stdout)[0]
    if inspect['Id'] != image or inspect['Architecture'] != 'amd64': raise ValueError('qualified_image_missing')
    subprocess.run(['docker', 'tag', image, tag], check=True)
    path = WORK / 'image-candidate.tar.gz'
    if path.exists(): raise ValueError('new_archive_required')
    with path.open('xb') as out:
        with gzip.GzipFile(fileobj=out, mode='wb', filename='', mtime=0) as zipped:
            process = subprocess.Popen(['docker', 'save', tag], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            while block := process.stdout.read(1024 * 1024): zipped.write(block)
            errors = process.stderr.read()
            if process.wait():
                private(WORK / 'image-save-error.private', errors)
                raise ValueError('image_export_failed')
    path.chmod(0o600)
    frozen = ROOT / '.dev/company-m365-ui-fix-20261022/source'
    fixed = PREVIOUS_DR / 'fixed-source'
    metadata = json.loads((frozen / 'source-manifest.json').read_text())
    changed = 'src/Sikkerheit.Host/Organizations/OrganizationLifecycle.cs'
    payload = {}
    for item in metadata['files']:
        name = item['path']
        original = frozen / name
        if sha(original) != item['sha256']: raise ValueError('frozen_source_changed')
        source = fixed / name if name == changed else original
        data = source.read_bytes()
        item['sha256'] = hashlib.sha256(data).hexdigest(); item['bytes'] = len(data)
        payload[name] = data
    if hashlib.sha256(payload[changed]).hexdigest() != tested['fixedSourceSha256']:
        raise ValueError('qualified_source_changed')
    metadata.update(kind='company-pilot-qualified-precision-fix', changedPublicInputs=[changed],
                    basedOnSourceManifestSha256=sha(frozen / 'source-manifest.json'), containsSecrets=False,
                    isCommittedRelease=False, imageId=image)
    manifest = (json.dumps(metadata, indent=2, sort_keys=True) + '\n').encode()
    payload['source-manifest.json'] = manifest
    source_archive = WORK / 'source-candidate.tar.gz'
    with source_archive.open('xb') as out:
        with gzip.GzipFile(fileobj=out, mode='wb', filename='', mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode='w') as archive:
                for name, data in sorted(payload.items()):
                    info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o644
                    archive.addfile(info, io.BytesIO(data))
    source_archive.chmod(0o600)
    identity = {'image': tag, 'imageId': image, 'previousImageId': tested['baseImageId'],
        'hostAssemblySha256': tested['hostAssemblySha256'], 'contractsAssemblySha256':
        '39429c025d353ee8fb953c27967c9ba87d3448cbf07363b85ae461d071fe1173',
        'sourceManifestSha256': hashlib.sha256(manifest).hexdigest(), 'changedPublicInputs': [changed],
        'qualifiedEvidence': str(PREVIOUS_DR / 'qualification-result.json'),
        'artifacts': {p.name: sha(p) for p in [path, source_archive]}}
    private(WORK / 'identity.json', json.dumps(identity, indent=2).encode())
    private(WORK / 'source-manifest.json', manifest)
    bundle = WORK / 'deployment.tar'
    with tarfile.open(bundle, 'x') as archive:
        for name in ['identity.json', 'image-candidate.tar.gz', 'source-candidate.tar.gz']:
            archive.add(WORK / name, arcname=name, recursive=False)
    bundle.chmod(0o600)
    private(WORK / 'bundle-receipt.json', json.dumps({'sha256': sha(bundle), 'bytes': bundle.stat().st_size}).encode())
    print(json.dumps({'preparedImageId': image, 'archiveBytes': bundle.stat().st_size, 'changedSourceFiles': 1}))


if __name__ == '__main__':
    os.umask(0o077)
    prepare()
