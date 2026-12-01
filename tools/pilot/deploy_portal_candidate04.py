"""Deploy only the already tested, explicitly approved candidate04; keep private evidence local."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile

from deploy_restore_fix import ROOT, SSH, private
from portal_presentation_fix import sha

WORK=ROOT/'.dev/company-portal-deploy-20261022'
PREPARED=ROOT/'.dev/company-portal-presentation-20261022'
TARGET='/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04'


def remote(mode,phase=None,timeout=180):
    phase=phase or mode
    if (WORK/(phase+'.stdout.private')).exists(): raise ValueError('new_phase_required')
    shared=(ROOT/'tools/pilot/restore_fix_remote.py').read_text().split('\ndef deploy(')[0]
    code=(shared+'\n'+(ROOT/'tools/pilot/portal_candidate04_remote.py').read_text()).encode()
    result=subprocess.run([*SSH,'python3 - '+shlex.quote(mode)],input=code,capture_output=True,timeout=timeout)
    private(WORK/(phase+'.stdout.private'),result.stdout);private(WORK/(phase+'.stderr.private'),result.stderr)
    if result.returncode: raise ValueError('remote_failed_'+phase)
    value=json.loads(result.stdout);private(WORK/(phase+'.json'),json.dumps(value,indent=2).encode())
    return value


def prepare():
    WORK.mkdir(mode=0o700)
    identity=json.loads((PREPARED/'deployment-identity.json').read_text())
    accepted=json.loads((PREPARED/'acceptance-result.json').read_text())
    if accepted['imageId']!=identity['imageId'] or accepted['status']!='passed_local_acceptance': raise ValueError('accepted_candidate_required')
    for name,digest in identity['artifacts'].items():
        if sha(PREPARED/name)!=digest: raise ValueError('prepared_artifact_changed')
    archive=WORK/'deployment.tar'
    with tarfile.open(archive,'x') as output:
        output.add(PREPARED/'deployment-identity.json',arcname='identity.json',recursive=False)
        for name in identity['artifacts']:output.add(PREPARED/name,arcname=name,recursive=False)
    private(WORK/'bundle-receipt.json',json.dumps({'sha256':sha(archive),'bytes':archive.stat().st_size}).encode())
    print('Approved candidate04 bundle verified and prepared.')


def upload():
    with (WORK/'deployment.tar').open('rb') as stream:
        result=subprocess.run([*SSH,'umask 077; set -C; cat > '+shlex.quote(TARGET+'/deployment.tar')],
                              stdin=stream,capture_output=True,timeout=240)
    private(WORK/'upload.stderr.private',result.stderr)
    if result.returncode: raise ValueError('upload_failed')
    print('Verified application/source bundle transferred; no service changed by upload.')


if __name__=='__main__':
    os.umask(0o077);mode=sys.argv[1]
    if mode=='prepare':prepare()
    elif mode=='upload':upload()
    else:
        value=remote(mode,timeout=600 if mode in ['deploy','post-backup'] else 180)
        if mode in ['preflight','snapshot']:
            state=value.get('snapshot',value)
            print(json.dumps({'image':state['app']['imageId'],'jobs':state['app']['jobsEnabled'],
                'scheduler':state['app']['schedulerEnabled'],'containers':len(state['containers']),'ready':state['ready']['status'],
                'extra':value.get('extra')}))
        else:print(json.dumps(value))
