"""Two Host fixes over exact candidate12r1; reuse image-only release/restore/preservation gates."""
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('release',ROOT/'tools/pilot/report_delivery_release.py')
release=importlib.util.module_from_spec(spec);spec.loader.exec_module(release)
release.WORK=ROOT/'.dev/mfa-presentation-deploy-20261027'
release.PREVIOUS=ROOT/'.dev/report-delivery-deploy-20261027-retry01'
release.BASE='sikkerheit-vps:report-delivery-20261027-candidate12r1'
release.BASE_ID='sha256:bb2e4c5284ead43836ac20470a8d2634b04049965f1728ec0e80275a4841f48b'
release.TAG='sikkerheit-vps:mfa-presentation-20261027-candidate13'
release.TARGET='/srv/sikkerheit-test-artifacts/mfa-presentation-20261027-c13'
release.OVERLAY=(
 'src/Sikkerheit.Host/Assessment/SavedFacts.cs','src/Sikkerheit.Host/Assessment/Texts.cs',
 'tools/pilot/report_delivery_release_remote.py','tools/pilot/mfa_presentation_release.py',
 'tools/pilot/mfa_presentation_release_remote.py')


def source():
    archive=release.PREVIOUS/'source-candidate.tar.gz'
    previous=json.loads((release.PREVIOUS/'identity.json').read_text())
    assert previous['imageId']==release.BASE_ID and release.sha(archive)==previous['artifacts'][archive.name]
    with tarfile.open(archive) as old:
        payload={m.name:(old.extractfile(m).read(),m.mode) for m in old.getmembers() if m.isfile()}
    manifest=json.loads(payload.pop('source-manifest.json')[0])
    for row in manifest['files']:assert release.hashlib.sha256(payload[row['path']][0]).hexdigest()==row['sha256']
    for name in release.OVERLAY:
        path=ROOT/name;assert path.is_file() and not path.is_symlink()
        payload[name]=(path.read_bytes(),0o644)
    document={'kind':'selected-m365-presentation-overlay','isCommittedRelease':False,'containsSecrets':False,
        'previousArchiveSha256':release.sha(archive),'overlay':list(release.OVERLAY),
        'files':[{'path':n,'bytes':len(v[0]),'sha256':release.hashlib.sha256(v[0]).hexdigest()} for n,v in sorted(payload.items())]}
    metadata=(json.dumps(document,sort_keys=True,indent=2)+'\n').encode()
    with (release.WORK/'source-candidate.tar.gz').open('xb') as raw,gzip.GzipFile(fileobj=raw,mode='wb',filename='',mtime=0) as zipped:
        with tarfile.open(fileobj=zipped,mode='w') as out:
            for name,(data,mode) in [*sorted(payload.items()),('source-manifest.json',(metadata,0o644))]:
                info=tarfile.TarInfo(name);info.size=len(data);info.mode=mode;info.mtime=0;out.addfile(info,io.BytesIO(data))
    release.save('source',{'files':len(payload),'sourceManifestSha256':release.hashlib.sha256(metadata).hexdigest(),
        'sourceArchiveSha256':release.sha(release.WORK/'source-candidate.tar.gz'),'selectedOverlay':list(release.OVERLAY)})
    print(json.dumps({'frozenFiles':len(payload),'selectedSourceFiles':len(release.OVERLAY)}))


def build():
    release.build()
    old=json.loads((release.PREVIOUS/'identity.json').read_text())
    new=json.loads((release.WORK/'image.json').read_text())
    assert old['portalFiles']==new['portalFiles'],'Unchanged portal source must produce identical static files'


def upload():
    release.run([*release.SSH,'umask 077; mkdir '+release.TARGET],'create-target')
    files=[release.WORK/'deployment.tar',ROOT/'tools/pilot/report_delivery_release_remote.py',ROOT/'tools/pilot/mfa_presentation_release_remote.py']
    release.run(['scp','-q',*[str(p) for p in files],'vardahei-vps:'+release.TARGET+'/'],'upload',timeout=300)
    digest=release.run([*release.SSH,'sha256sum '+release.TARGET+'/deployment.tar'],'upload-check').decode().split()[0]
    assert digest==json.loads((release.WORK/'bundle.json').read_text())['sha256']
    print('Frozen artifacts uploaded; services unchanged.')


def remote(mode):
    value=json.loads(release.run([*release.SSH,'python3 -I '+release.TARGET+'/mfa_presentation_release_remote.py '+mode],mode,timeout=600))
    release.save(mode,value);print(json.dumps(value))


if __name__=='__main__':
    os.umask(0o077);release.WORK.mkdir(parents=True,exist_ok=True);mode=sys.argv[1]
    actions={'source':source,'freeze':release.freeze,'build':build,'export':release.export,'upload':upload}
    if mode in actions:actions[mode]()
    elif mode in ('deploy','final','rollback'):remote(mode)
    else:raise ValueError('Unknown mode')
