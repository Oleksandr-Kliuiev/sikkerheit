"""Prepare a sealed Linux lab that waits for the operator before starting its active timeout."""
import hashlib
import argparse
import json
from pathlib import Path
import shlex
import subprocess

ROOT=Path(__file__).resolve().parents[2]
WORK=ROOT/'.dev/linux-agent-20261024'
HERE=WORK/'timeout-recovery-20261025'


def remote(args,**kwargs):return subprocess.run(['ssh','-o','BatchMode=yes','hermes',*args],capture_output=True,check=True,**kwargs)


def prepare(without_recovery=False):
    stage=json.loads((HERE/'stage.json').read_text());public=stage['root'];identifier=stage['identifier']
    recovery=None
    if not without_recovery:
        old=json.loads((HERE/'old-stage.json').read_text());old_id=old['identifier']
        controller_sha=hashlib.sha256((WORK/'root-input/lab_controller.py').read_bytes()).hexdigest()
        unit=remote(['cat /etc/systemd/system/sikkerheit-linux-lab-'+old_id+'.service']).stdout
        recovery={'identifier':old_id,'controllerSha256':controller_sha,'unitSha256':hashlib.sha256(unit).hexdigest()}
    conf={'identifier':identifier,'public':public,'uid':1000,'user':'oleksandr-linux-second','standbySeconds':86400,'activeSeconds':7200,
        'deb':'deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb','debProof':'deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb.json',
        'recover':recovery}
    inputs=HERE/'root-input';inputs.mkdir(mode=0o700)
    for name in ('lab_controller.py','lab_reference.py','lab_service_probe.py','recover_expired_lab.py'):
        (inputs/name).write_bytes((ROOT/'tools/linux'/name).read_bytes())
    (inputs/'lab.json').write_text(json.dumps(conf,indent=2))
    proof=remote(['cat '+public+'/'+conf['debProof']]).stdout;(HERE/'package.json').write_bytes(proof)
    manifest={}
    for name in ('publish','probe'):
        local=WORK/('publish-final' if name=='publish' else 'probe-final')
        for p in local.iterdir():
            if p.is_file() and p.suffix!='.pdb':manifest[name+'/'+p.name]=hashlib.sha256(p.read_bytes()).hexdigest()
    manifest[conf['deb']]=json.loads(proof)['sha256'];manifest[conf['debProof']]=hashlib.sha256(proof).hexdigest()
    for p in inputs.iterdir():manifest['root-input/'+p.name]=hashlib.sha256(p.read_bytes()).hexdigest()
    (HERE/'manifest.json').write_text(json.dumps(manifest,indent=2))
    bootstrap='''import os,pathlib,hashlib,json,shutil,subprocess,importlib.util
source=pathlib.Path(PUBLIC);expected=MANIFEST
assert os.geteuid()==0 and source.is_dir() and not source.is_symlink() and source.stat().st_uid==1000
for name,digest in expected.items():
 p=source/name
 assert p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==digest
conf=json.loads((source/'root-input/lab.json').read_text());root=pathlib.Path('/var/lib/sikkerheit-linux-lab-'+conf['identifier'])
assert not root.is_symlink()
if root.exists():assert root.stat().st_uid==0 and root.stat().st_mode&0o777==0o700
else:
 os.umask(0o077);root.mkdir(mode=0o700)
 for name in expected:
  destination=root/(name[len('root-input/'):] if name.startswith('root-input/') else name)
  destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source/name,destination)
  destination.chmod(0o700 if destination.name in ('Sikkerheit.Agent','Sikkerheit.LinuxNativeProbe') else 0o600)
for name,digest in expected.items():
 p=root/(name[len('root-input/'):] if name.startswith('root-input/') else name)
 assert p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and hashlib.sha256(p.read_bytes()).hexdigest()==digest
spec=importlib.util.spec_from_file_location('owned_recovery',root/'recover_expired_lab.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
recovery=m.recover(conf['recover'],source,root) if conf['recover'] else {'notNeeded':True}
# Export only the bounded owned-recovery result through a non-following directory descriptor.
fd=os.open(source,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
 try:target=os.open('previous-recovery.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
 except FileExistsError:target=None
 if target is not None:
  with os.fdopen(target,'w') as out:json.dump(recovery,out,indent=2);os.fchown(out.fileno(),1000,1000)
finally:os.close(fd)
unit='sikkerheit-linux-lab-'+conf['identifier']+'.service';path=pathlib.Path('/etc/systemd/system')/unit
text='[Unit]\\nDescription=Sikkerheit owned Linux qualification lab\\nAfter=network-online.target ssh.service tailscaled.service\\nWants=network-online.target\\n[Service]\\nType=simple\\nUser=root\\nUMask=0077\\nExecStart=/usr/bin/python3 -I '+str(root/'lab_controller.py')+'\\nTimeoutStopSec=150\\n[Install]\\nWantedBy=multi-user.target\\n'
assert not path.is_symlink()
if path.exists():assert path.stat().st_uid==0 and path.read_text()==text
else:path.write_text(text);path.chmod(0o644)
subprocess.run(['systemctl','daemon-reload'],check=True);subprocess.run(['systemctl','enable','--now',unit],check=True)
print(json.dumps({'started':True,'mode':'standby_until_operator_start','agentNotInstalledYet':True,'statusFile':str(source/'status.json'),'previousRecovery':recovery}))
'''
    bootstrap=bootstrap.replace('PUBLIC',repr(public)).replace('MANIFEST',repr(manifest))
    launcher='#!/bin/sh\nset -eu\nexec /usr/bin/python3 - <<\'SIKKERHEIT_STANDBY\'\n'+bootstrap+'\nSIKKERHEIT_STANDBY\n'
    (HERE/'start-lab.sh').write_text(launcher)
    print(json.dumps({'prepared':True,'files':len(manifest),'launcherSha256':hashlib.sha256(launcher.encode()).hexdigest(),'packageSha256':json.loads(proof)['sha256'],'remote':public+'/start-lab.sh'}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path);p.add_argument('--without-recovery',action='store_true');a=p.parse_args()
    if a.work:HERE=a.work.resolve(strict=True)
    prepare(a.without_recovery)
