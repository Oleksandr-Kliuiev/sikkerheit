"""Frozen root-only repair of the single owned lab package; preserves identity and proves read-only block access."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import time


def repair(public,identifier,expected):
    os.umask(0o077);public=Path(public);root=Path('/var/lib/sikkerheit-linux-lab-'+identifier)
    if os.geteuid()!=0 or root.is_symlink() or root.stat().st_uid!=0 or root.stat().st_mode&0o777!=0o700:raise RuntimeError('Owned root lab required')
    if json.loads((root/'state.json').read_text())['phase']!='waiting-first-verified':raise RuntimeError('Unexpected controller phase')
    if public.is_symlink() or public.stat().st_uid!=1000:raise RuntimeError('Private lab input required')
    for name,digest in expected.items():
        p=public/name
        if p.is_symlink() or not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=digest:raise RuntimeError('Frozen repair input changed')
    destination=root/'repair03';destination.mkdir(mode=0o700)
    for name in ('repair_installed_lab.py','deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb','deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb.json'):
        p=destination/name;p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(public/name,p);p.chmod(0o600)
        if hashlib.sha256(p.read_bytes()).hexdigest()!=expected[name]:raise RuntimeError('Repair snapshot changed while copying')
    def run(args,timeout=150):
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
        if p.returncode:raise RuntimeError('Owned repair command failed: '+args[0])
        return p.stdout
    def probe():return json.loads(run([str(root/'probe/Sikkerheit.LinuxNativeProbe'),'state','/var/lib/sikkerheit-agent']))
    def show():
        out=run(['systemctl','show','sikkerheit-agent.service','--property=MainPID,ActiveState,DevicePolicy,DeviceAllow,PrivateDevices,ControlGroup'])
        return dict(line.split('=',1) for line in out.splitlines() if '=' in line)
    def active():
        for _ in range(60):
            s=show()
            if s.get('ActiveState')=='active' and int(s.get('MainPID','0'))>0:return s
            time.sleep(1)
        raise RuntimeError('Repaired service did not start')
    def view(s):
        raw=run(['nsenter','--target',s['MainPID'],'--mount','--','/usr/bin/lsblk','--json','--paths','--output','NAME,TYPE,FSTYPE,MOUNTPOINTS'])
        value=json.loads(raw);(destination/('namespace-'+s['PrivateDevices']+'.json')).write_text(raw)
        def nodes(items):
            result=[]
            for item in items:
                if '/' in (item.get('mountpoints') or []):result.append({'type':item.get('type'),'fstype':item.get('fstype')})
                result+=nodes(item.get('children',[]))
            return result
        return nodes(value['blockdevices'])
    baseline=json.loads((root/'deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb.json').read_text())
    for name,digest in baseline['payload'].items():
        p=Path('/opt/sikkerheit/agent')/name
        if p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest()!=digest:raise RuntimeError('Current package changed')
    before=probe();service_before=active();view_before=view(service_before)
    run(['dpkg','--install',str(destination/'deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb')])
    service_after=active();view_after=view(service_after)
    proof=json.loads((destination/'deb/sikkerheit-agent_0.3.3_amd64_unsigned.deb.json').read_text())
    for name,digest in proof['payload'].items():
        p=Path('/opt/sikkerheit/agent')/name
        if p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest()!=digest:raise RuntimeError('Installed repair differs')
    if service_after.get('PrivateDevices')!='no' or service_after.get('DevicePolicy')!='closed' or service_after.get('DeviceAllow')!='block-* r':raise RuntimeError('Unexpected device policy')
    if not view_after:raise RuntimeError('Root topology remains hidden')
    # Enter only the owned agent cgroup, then attempt open without ever writing a byte to the device.
    cgroup=service_after['ControlGroup']
    if cgroup!='/system.slice/sikkerheit-agent.service':raise RuntimeError('Unexpected service cgroup')
    group=Path('/sys/fs/cgroup')/cgroup.lstrip('/')/'cgroup.procs'
    source=Path(run(['findmnt','-n','-r','-o','SOURCE','--target','/']).strip()).resolve(strict=True)
    if not str(source).startswith('/dev/') or not stat.S_ISBLK(source.stat().st_mode):raise RuntimeError('Native root block device required')
    code='''import os,sys,json
from pathlib import Path
Path(sys.argv[1]).write_text(str(os.getpid()))
f=os.open(sys.argv[2],os.O_RDONLY|os.O_NONBLOCK);os.close(f)
try:
 f=os.open(sys.argv[2],os.O_WRONLY|os.O_NONBLOCK);os.close(f);raise RuntimeError('Block write was permitted; no bytes written')
except PermissionError:
 print(json.dumps({'rootBlockReadable':True,'rootBlockWriteOpenDenied':True,'bytesWritten':0}))
'''
    block=json.loads(run(['/usr/bin/python3','-I','-c',code,str(group),str(source)]))
    after=probe()
    for key in ('keyThumbprint','cipherSha256','installationId','deviceId'):
        if before[key]!=after[key]:raise RuntimeError('Package repair changed identity')
    if not after['decrypts'] or not after['cngEquivalentSigns']:raise RuntimeError('Keys failed after repair')
    run(['systemctl','stop','sikkerheit-agent.service'])
    with sqlite3.connect('/var/lib/sikkerheit-agent/agent.db') as db:db.execute("delete from kv where key in ('lastScanAt','lastCheckInAt')")
    run(['systemctl','start','sikkerheit-agent.service']);active()
    result={'repaired':True,'installedVersion':'0.3.3','payloadFilesVerified':len(proof['payload']),'serviceBefore':service_before,'serviceAfter':service_after,'rootTopologyBefore':view_before,'rootTopologyAfter':view_after,'blockDeviceControl':block,'identityPreserved':True,'before':before,'after':after,'freshScanRequestedLocally':True}
    (destination/'proof.json').write_text(json.dumps(result,indent=2))
    fd=os.open(public,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        out=os.open('repair-profile.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(out,'w') as f:json.dump(result,f,indent=2);os.fchown(f.fileno(),1000,1000)
    finally:os.close(fd)
    print(json.dumps({'repaired':True,'identityPreserved':True,'rootBlockWriteDenied':True,'bytesWritten':0,'controllerWaitingForVpsProof':True}))


if __name__=='__main__':
    # The generated launcher calls repair() with an immutable literal manifest after hashing this source.
    raise SystemExit('Use the frozen owned-lab repair launcher')
