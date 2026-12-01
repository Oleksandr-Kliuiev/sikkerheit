"""Prepare a reviewable local candidate04 bundle. Does not upload, deploy or alter runtime configuration."""
import gzip
import hashlib
import io
import json
import os
import subprocess
import tarfile

from portal_presentation_fix import WORK, BASE, TAG, sha, identity_file


def prepare():
    tested = json.loads(identity_file().read_text())
    target = 'sikkerheit-vps:company-m365-pilot-20261022-candidate04'
    current = json.loads(subprocess.run(['docker', 'image', 'inspect', TAG], capture_output=True, check=True).stdout)[0]
    if current['Id'] != tested['imageId']: raise ValueError('tested_image_required')
    subprocess.run(['docker', 'tag', tested['imageId'], target], check=True)
    image_path = WORK / 'image-candidate.tar.gz'
    with image_path.open('xb') as output:
        with gzip.GzipFile(fileobj=output, mode='wb', filename='', mtime=0) as zipped:
            process = subprocess.Popen(['docker', 'save', target], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            while block := process.stdout.read(1024 * 1024): zipped.write(block)
            errors = process.stderr.read()
            if process.wait():
                (WORK / 'image-save-error.private').write_bytes(errors)
                raise ValueError('image_export_failed')
    source = WORK / 'source'
    payload = {}
    for path in source.rglob('*'):
        relative = path.relative_to(source)
        if set(relative.parts) & {'bin','obj','node_modules','wwwroot'} or relative.name in ['source-manifest.json','NuGet.Config']: continue
        if path.is_symlink(): raise ValueError('symlink_refused')
        if path.is_file(): payload[str(relative)] = path.read_bytes()
    metadata = {'kind':'company-pilot-portal-presentation-fix','baseImageId':BASE,'imageId':tested['imageId'],
        'containsSecrets':False,'isCommittedRelease':False,'files':[
            {'path':name,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()} for name,data in sorted(payload.items())]}
    manifest = (json.dumps(metadata,indent=2,sort_keys=True)+'\n').encode()
    (WORK / 'source-manifest-final.json').write_bytes(manifest)
    payload['source-manifest.json'] = manifest
    source_path = WORK / 'source-candidate.tar.gz'
    with source_path.open('xb') as output:
        with gzip.GzipFile(fileobj=output,mode='wb',filename='',mtime=0) as zipped:
            with tarfile.open(fileobj=zipped,mode='w') as archive:
                for name,data in sorted(payload.items()):
                    entry=tarfile.TarInfo(name);entry.size=len(data);entry.mode=0o644
                    archive.addfile(entry,io.BytesIO(data))
    identity = {**tested,'image':target,'previousImageId':BASE,'sourceManifestSha256':hashlib.sha256(manifest).hexdigest(),
        'artifacts':{p.name:sha(p) for p in [image_path,source_path]},'productionDeployed':False}
    (WORK / 'deployment-identity.json').write_text(json.dumps(identity,indent=2))
    plan = {'requiresOwnerDeploymentApproval':True,'image':target,'imageId':tested['imageId'],'rollbackImageId':BASE,
        'scope':'Only the Sikkerheit app image; existing database, Caddy, credentials, M365 and neighbours remain in place.',
        'jobsEnabled':False,'schedulerEnabled':False,'assessmentModesChanged':False,'migrationsAdded':False,
        'preflight':'Compare live app/image/config and M365 hashes with production-readonly.json before applying.',
        'acceptance':'Health/readiness, all six checks, effective disabled automation, roles and report content.',
        'sourceArchiveSha256':sha(source_path),'imageArchiveSha256':sha(image_path)}
    (WORK / 'deployment-proposal.json').write_text(json.dumps(plan,indent=2))
    print(json.dumps({'prepared':True,'image':target,'imageId':tested['imageId'],'deployed':False,
        'imageArchiveBytes':image_path.stat().st_size,'sourceFiles':len(metadata['files'])}))


if __name__ == '__main__':
    os.umask(0o077)
    prepare()
