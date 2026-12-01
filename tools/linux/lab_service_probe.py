"""Read-only native collection under the installed service profile and real cgroup device denials."""
import json
import os
from pathlib import Path
import stat
import subprocess

UNIT='sikkerheit-agent.service'


def run(args):
    p=subprocess.run(args,capture_output=True,text=True,timeout=120)
    if p.returncode:raise RuntimeError('Service probe failed: '+args[0])
    return p.stdout


def qualify(identifier,data):
    unit=Path('/usr/lib/systemd/system')/UNIT
    properties=[];section=''
    security={'User','Group','WorkingDirectory','UMask','StateDirectory','StateDirectoryMode','NoNewPrivileges','ProtectSystem',
        'ProtectHome','PrivateTmp','PrivateDevices','ProtectKernelTunables','ProtectKernelModules','ProtectControlGroups',
        'RestrictSUIDSGID','LockPersonality','RestrictAddressFamilies','CapabilityBoundingSet','ReadWritePaths','DevicePolicy','DeviceAllow','LimitCORE'}
    for raw in unit.read_text().splitlines():
        line=raw.strip()
        if line.startswith('['):section=line
        if section=='[Service]' and '=' in line and line.split('=',1)[0] in security:properties+=['--property='+line]
    output=data/'native-service-collect.json'
    try:
        run(['systemd-run','--quiet','--wait','--collect','--unit=sikkerheit-linux-collect-'+identifier,*properties,
             '/opt/sikkerheit/agent/Sikkerheit.Agent','--collect',str(output)])
        batch=json.loads(output.read_text())
    finally:
        if output.is_file() and not output.is_symlink():output.unlink()
    control=run(['systemctl','show',UNIT,'--property=ControlGroup,DevicePolicy,DeviceAllow,PrivateDevices'])
    service=dict(line.split('=',1) for line in control.splitlines() if '=' in line)
    if service.get('DevicePolicy')!='closed' or service.get('DeviceAllow')!='block-* r' or service.get('PrivateDevices')!='no':
        raise RuntimeError('Installed device policy differs')
    if service['ControlGroup']!='/system.slice/sikkerheit-agent.service':raise RuntimeError('Foreign cgroup')
    source=Path(run(['findmnt','-n','-r','-o','SOURCE','--target','/']).strip()).resolve(strict=True)
    if not str(source).startswith('/dev/') or not stat.S_ISBLK(source.stat().st_mode):raise RuntimeError('Local root block device required')
    code='''import os,sys,json
from pathlib import Path
Path(sys.argv[1]).write_text(str(os.getpid()))
f=os.open(sys.argv[2],os.O_RDONLY|os.O_NONBLOCK);os.close(f)
try:
 f=os.open(sys.argv[2],os.O_WRONLY|os.O_NONBLOCK);os.close(f);raise RuntimeError('Write-open permitted; no bytes written')
except PermissionError:print(json.dumps({'readable':True,'writeOpenDenied':True,'bytesWritten':0}))
'''
    denial=json.loads(run(['/usr/bin/python3','-I','-c',code,'/sys/fs/cgroup'+service['ControlGroup']+'/cgroup.procs',str(source)]))
    return {'observations':batch['observations'],'serviceProfileCopied':True,'blockDeviceControl':denial,'policy':service}
