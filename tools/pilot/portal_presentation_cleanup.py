"""Remove only this task's disposable lab and copied secrets; preserve all unrelated containers."""
from datetime import datetime, timezone
import json
import os
import shutil
import signal
import subprocess

from portal_presentation_fix import WORK, lab, identity_file


def cleanup():
    p = lab(); material, runtime, _, _ = p.context()
    read = lambda name: json.loads((WORK / name).read_text())
    visual = read('ui-audit.json')
    if len(visual['results']) != 72 or visual['pageErrors'] or any(
        item['level'] == 'error' for row in visual['results'] for item in row['findings']):
        raise ValueError('visual_acceptance_required')
    expected = json.loads(identity_file().read_text())['imageId']
    if read('runtime-preservation.json')['imageId'] != expected: raise ValueError('wrong_tested_image')
    gateway = read('gateway.json')
    process = subprocess.run(['ps','-p',str(gateway['pid']),'-o','command='],capture_output=True,text=True).stdout
    if 'portal_presentation_acceptance.py gateway' not in process: raise ValueError('foreign_gateway_pid_refused')
    os.kill(gateway['pid'], signal.SIGTERM)
    runtime.compose('logs','--no-log-prefix','--no-color','egress',phase='final-egress-readback')
    runtime.compose('down','--remove-orphans',phase='presentation-cleanup-project')
    for volume in [runtime.MATERIAL,runtime.DATABASE]:
        value=json.loads(runtime.docker('volume','inspect',volume,phase='presentation-inspect-'+volume).stdout)[0]
        if value['Labels'].get('sikkerheit.restore') != p.dr.PROJECT: raise ValueError('foreign_volume_refused')
        runtime.docker('volume','rm',volume,phase='presentation-remove-'+volume)
    before=json.loads((p.LAB/'local-containers-before.json').read_text());after=runtime.baseline()
    changes={k:{'before':before.get(k),'after':after.get(k)} for k in set(before)|set(after) if before.get(k)!=after.get(k)}
    for path in [material.INSTALL,p.LAB/'recovery/offline-work',p.LAB/'recovery/material']:
        if path.is_symlink() or p.LAB not in path.parents: raise ValueError('unsafe_secret_cleanup')
        shutil.rmtree(path)
    removed=[]
    paths=[*WORK.rglob('lab-sessions.json'),*WORK.rglob('api-*-me*.private'),*p.LAB.glob('acceptance-probe-sessions*')]
    for path in paths:
        if path.exists(): path.unlink();removed.append(str(path.relative_to(WORK)))
    for kind, command in [('containers',['ps','-aq']),('networks',['network','ls','-q']),('volumes',['volume','ls','-q'])]:
        label='sikkerheit.restore='+p.dr.PROJECT if kind=='volumes' else 'com.docker.compose.project='+p.dr.PROJECT
        if runtime.docker(*command,'--filter','label='+label,phase='presentation-cleanup-'+kind).stdout.strip():
            raise ValueError('cleanup_incomplete')
    result={'finishedAt':datetime.now(timezone.utc).isoformat(),'ownResourcesRemoved':True,'copiedPlaintextMaterialRemoved':True,
        'fixtureSessionsRemoved':True,'gatewayStopped':True,'otherLocalContainersUnchanged':not changes,
        'otherLocalContainerCount':len(before),'changes':changes,'removedSessionFiles':removed}
    (WORK/'cleanup-result.json').write_text(json.dumps(result,indent=2))
    print(json.dumps({k:v for k,v in result.items() if k!='removedSessionFiles'}))


if __name__=='__main__':
    os.umask(0o077)
    cleanup()
