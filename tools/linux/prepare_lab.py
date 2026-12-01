"""Freeze an owned root/systemd test bundle after an unprivileged hermes package build; no installation."""
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import time

ROOT=Path(__file__).resolve().parents[2]
WORK=ROOT/'.dev/linux-agent-20261024'


def prepare():
    stage=json.loads((WORK/'hermes-stage.json').read_text());identifier=stage['identifier'];remote=stage['root']
    local=WORK/'root-input';local.mkdir(mode=0o700)
    for name in ('lab_controller.py','lab_reference.py'):
        (local/name).write_bytes((ROOT/'tools/linux'/name).read_bytes())
    # The native package and probe were already hash-verified on hermes. Freeze exact package metadata locally too.
    for name in ('user-stage-proof.json','deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb.json'):
        p=subprocess.run(['ssh','-o','BatchMode=yes','hermes','cat '+remote+'/'+name],capture_output=True,check=True)
        (local/Path(name).name).write_bytes(p.stdout)
    settings={'identifier':identifier,'public':remote,'uid':1000,'user':'oleksandr-linux-second','deb':'deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb','debProof':'deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb.json','deadline':int(time.time())+4*3600}
    (local/'lab.json').write_text(json.dumps(settings,indent=2)+'\n')
    manifest={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in local.iterdir()}
    (local/'root-manifest.json').write_text(json.dumps(manifest,indent=2))
    # Bootstrap checks every user-owned input, then snapshots it into a private, root-owned location.
    bootstrap='''import hashlib,json,os,pathlib,shutil,subprocess,sys
src=pathlib.Path(SOURCE);expected=EXPECTED
assert os.geteuid()==0 and src.is_dir() and not src.is_symlink() and src.stat().st_uid==1000
for p,h in expected.items():
 f=src/p
 assert f.is_file() and not f.is_symlink() and hashlib.sha256(f.read_bytes()).hexdigest()==h
conf=json.loads((src/'root-input/lab.json').read_text());identifier=conf['identifier']
root=pathlib.Path('/var/lib/sikkerheit-linux-lab-'+identifier)
assert not root.exists() and not root.is_symlink()
for p in ('/var/lib/sikkerheit-agent','/opt/sikkerheit/agent','/etc/systemd/system/sikkerheit-agent.service','/usr/lib/systemd/system/sikkerheit-agent.service'):
 assert not pathlib.Path(p).exists() and not pathlib.Path(p).is_symlink(), 'Existing agent refused'
os.umask(0o077);root.mkdir(mode=0o700)
try:
 for name in ('publish','probe','deb'):
  shutil.copytree(src/name,root/name,symlinks=False)
 for p in (src/'root-input').iterdir():shutil.copyfile(p,root/p.name)
 # Verify the immutable snapshot after copying, before any root execution.
 for p,h in expected.items():
  dest=root/p[len('root-input/'):] if p.startswith('root-input/') else root/p
  assert dest.is_file() and not dest.is_symlink() and hashlib.sha256(dest.read_bytes()).hexdigest()==h
 for p in root.rglob('*'):
  assert not p.is_symlink()
  os.chmod(p,0o700 if p.is_dir() or p.name in ('Sikkerheit.Agent','Sikkerheit.LinuxNativeProbe') else 0o600)
 unit='sikkerheit-linux-lab-'+identifier+'.service';unitpath=pathlib.Path('/etc/systemd/system')/unit
 assert not unitpath.exists() and not unitpath.is_symlink()
 unitpath.write_text('[Unit]\\nDescription=Sikkerheit owned Linux qualification lab\\nAfter=network-online.target ssh.service tailscaled.service\\nWants=network-online.target\\n[Service]\\nType=simple\\nUser=root\\nUMask=0077\\nExecStart=/usr/bin/python3 -I '+str(root/'lab_controller.py')+'\\nTimeoutStopSec=150\\n[Install]\\nWantedBy=multi-user.target\\n')
 os.chmod(unitpath,0o644)
 subprocess.run(['systemctl','daemon-reload'],check=True);subprocess.run(['systemctl','enable','--now',unit],check=True)
 print(json.dumps({'started':True,'unit':unit,'statusFile':str(src/'status.json'),'automaticRebootGate':'operator must verify VPS data first'}))
except BaseException:
 # Never delete a partially installed agent automatically from bootstrap; controller owns its cleanup.
 raise
'''
    original=json.loads(subprocess.run(['ssh','-o','BatchMode=yes','hermes','cat '+remote+'/hermes-input-manifest.json'],capture_output=True,check=True).stdout)
    frozen={p:h for p,h in original.items() if p.startswith(('publish/','probe/'))}
    proof=json.loads((local/'sikkerheit-agent_0.3.3_amd64_unsigned.deb.json').read_text())
    frozen[settings['deb']]=proof['sha256']
    for p in local.iterdir():frozen['root-input/'+p.name]=hashlib.sha256(p.read_bytes()).hexdigest()
    bootstrap=bootstrap.replace('SOURCE',repr(remote)).replace('EXPECTED',repr(frozen))
    launcher='#!/bin/sh\nset -eu\n[ "$(id -u)" = 0 ] || { echo "Run this owned lab with sudo" >&2; exit 1; }\nexec /usr/bin/python3 - <<\'SIKKERHEIT_LINUX_LAB\'\n'+bootstrap+'\nSIKKERHEIT_LINUX_LAB\n'
    (WORK/'root-launcher.sh').write_text(launcher)
    (WORK/'root-launcher-proof.json').write_text(json.dumps({'sha256':hashlib.sha256(launcher.encode()).hexdigest(),'inputFiles':len(frozen),'identifier':identifier,'rootDirectory':'/var/lib/sikkerheit-linux-lab-'+identifier,'rootExecuted':False},indent=2))
    print(json.dumps({'prepared':True,'inputFiles':len(frozen),'launcherSha256':hashlib.sha256(launcher.encode()).hexdigest()}))


if __name__=='__main__':prepare()
