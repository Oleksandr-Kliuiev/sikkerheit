"""Recover only the named expired fixture; restore its missing /opt and retain bounded evidence."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def recover(config,public,new_root):
    identifier=config['identifier'];old=Path('/var/lib/sikkerheit-linux-lab-'+identifier)
    if len(identifier)!=32 or any(c not in '0123456789abcdef' for c in identifier):raise RuntimeError('Invalid expired fixture')
    if (new_root/'recovery.json').exists():return json.loads((new_root/'recovery.json').read_text())
    if not old.is_dir() or old.is_symlink() or old.stat().st_uid!=0 or old.stat().st_mode&0o777!=0o700:raise RuntimeError('Owned expired root directory required')
    conf=json.loads((old/'lab.json').read_text());failure=json.loads((old/'failure.json').read_text())
    if conf['identifier']!=identifier or failure.get('type')!='TimeoutError' or failure.get('phase')!='waiting-first-verified':raise RuntimeError('Unexpected expired fixture state')
    if hashlib.sha256((old/'lab_controller.py').read_bytes()).hexdigest()!=config['controllerSha256']:raise RuntimeError('Expired controller changed')
    for p in (Path('/var/lib/sikkerheit-agent'),Path('/opt/sikkerheit/agent'),Path('/usr/lib/systemd/system/sikkerheit-agent.service')):
        if p.exists() or p.is_symlink():raise RuntimeError('An installation still exists; no recovery deletion allowed')
    unit='sikkerheit-linux-lab-'+identifier+'.service';unitfile=Path('/etc/systemd/system')/unit
    if unitfile.is_symlink() or unitfile.stat().st_uid!=0 or hashlib.sha256(unitfile.read_bytes()).hexdigest()!=config['unitSha256']:
        raise RuntimeError('Expired unit differs')
    if str(old/'lab_controller.py') not in unitfile.read_text():raise RuntimeError('Foreign unit')
    if any(p.is_symlink() for p in old.rglob('*')):raise RuntimeError('Linked expired root work refused')
    names=('baseline','failure','cleanup-failure','first-scan','root-key-tests','root-reference','installed','ordinary-user-denials')
    evidence={name:json.loads((old/(name+'.json')).read_text()) for name in names if (old/(name+'.json')).is_file()}
    (new_root/'expired-evidence.json').write_text(json.dumps(evidence,indent=2))
    baseline=evidence['baseline'];mode=int(baseline['sharedModes']['/opt'],8);restored=False
    if not Path('/opt').exists():
        if Path('/opt').is_symlink() or mode&0o022:raise RuntimeError('Unsafe shared ancestor')
        Path('/opt').mkdir(mode=mode);os.chmod('/opt',mode);os.chown('/opt',0,0);restored=True
    if not Path('/opt').is_dir() or Path('/opt').is_symlink() or Path('/opt').stat().st_uid!=0:raise RuntimeError('Unexpected /opt')
    if {p:oct(Path(p).stat().st_mode&0o7777) for p in baseline['sharedModes']}!=baseline['sharedModes']:raise RuntimeError('Shared modes differ')
    for args in (['systemctl','stop',unit],['systemctl','disable',unit]):subprocess.run(args,check=True,capture_output=True)
    unitfile.unlink();subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)
    subprocess.run(['systemctl','reset-failed',unit],capture_output=True)
    shutil.rmtree(old)
    proof={'expiredRootRemoved':not old.exists(),'expiredUnitRemoved':not unitfile.exists(),'optRestored':restored,
           'optOwner':'0:0','optMode':oct(Path('/opt').stat().st_mode&0o777),'baselineGroupWasRecorded':False,'sharedModesPreserved':True}
    (new_root/'recovery.json').write_text(json.dumps(proof,indent=2))
    return proof
