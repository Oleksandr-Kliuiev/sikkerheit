"""Owned hermes lab: fixed gates, systemd recovery, one reboot, network revocation and scoped purge."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import shutil
import sqlite3
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location('owned_linux_reference',HERE/'lab_reference.py')
REFERENCE=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(REFERENCE)
compare=REFERENCE.compare
SETTINGS=json.loads((HERE/'lab.json').read_text())
IDENTIFIER=SETTINGS['identifier']; USER=SETTINGS['user']; UID=SETTINGS['uid']
PUBLIC=Path(SETTINGS['public']); DATA=Path('/var/lib/sikkerheit-agent')
AGENT='/opt/sikkerheit/agent/Sikkerheit.Agent'; UNIT='sikkerheit-agent.service'
LABUNIT='sikkerheit-linux-lab-'+IDENTIFIER+'.service'
STATE=HERE/'state.json'; RUNTIME=HERE/'runtime.json'
TIMES=json.loads(RUNTIME.read_text()) if RUNTIME.exists() else {}
DEADLINE=TIMES.get('activeDeadline') or TIMES.get('standbyDeadline') or SETTINGS.get('deadline',time.time()+86400)


def run(args, check=True, timeout=150):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if check and p.returncode: raise RuntimeError('Command failed: '+args[0])
    return p


def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(name,value):
    raw=json.dumps(value,indent=2)+'\n'
    (HERE/(name+'.json')).write_text(raw)
    # The public directory is private to the requesting user. Do not follow user-created output symlinks.
    destination=PUBLIC/(name+'.json')
    if destination.is_symlink(): raise RuntimeError('Linked evidence refused')
    temp=PUBLIC/('.'+name+'.root-temp')
    with temp.open('x') as f:f.write(raw)
    os.chmod(temp,0o600);os.chown(temp,UID,UID);os.replace(temp,destination)


def phase(value):
    STATE.write_text(json.dumps({'phase':value}));save('status',{'phase':value,'bootId':boot(),'deadline':DEADLINE})


def boot():return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def deadline():
    if time.time()>DEADLINE:raise TimeoutError('Lab deadline reached')


def gate(name):
    deadline()
    phase('waiting-'+name)
    path=PUBLIC/(name+'.gate')
    while not path.exists(): deadline();time.sleep(2)
    deadline();st=path.lstat()
    if not path.is_file() or path.is_symlink() or st.st_uid!=UID or path.read_text().strip()!=IDENTIFIER:
        raise RuntimeError('Invalid fixed gate: '+name)
    path.unlink()


def dbstate():
    p=DATA/'agent.db'
    if not p.exists(): return {}
    with sqlite3.connect('file:'+str(p)+'?mode=ro',uri=True) as db:
        return dict(db.execute('select key,value from kv'))


def probe():
    return json.loads(run([str(HERE/'probe/Sikkerheit.LinuxNativeProbe'),'state',str(DATA)]).stdout)


def service():
    result=run(['systemctl','show',UNIT,'--property=ActiveState,SubState,MainPID,NRestarts,User,FragmentPath,UnitFileState,PrivateDevices,DevicePolicy,DeviceAllow,ControlGroup']).stdout
    return dict(line.split('=',1) for line in result.splitlines() if '=' in line)


def active(wait=90):
    until=time.monotonic()+wait
    while time.monotonic()<until:
        s=service()
        if s.get('ActiveState')=='active' and int(s.get('MainPID','0'))>0:
            uid=Path('/proc/'+s['MainPID']+'/status').read_text().split('Uid:',1)[1].splitlines()[0].split()
            if uid!=['0']*4: raise RuntimeError('Agent is not root')
            return s
        deadline();time.sleep(1)
    raise RuntimeError('Agent did not become active')


def waitstate(predicate,timeout=180):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        state=dbstate()
        if predicate(state):return state
        deadline();time.sleep(2)
    raise RuntimeError('Agent state wait timed out')


def fresh_scan():
    run(['systemctl','stop',UNIT])
    with sqlite3.connect(DATA/'agent.db') as db:
        db.execute("delete from kv where key in ('lastScanAt','lastCheckInAt','backoffUntil')")
    run(['systemctl','start',UNIT]);active()


def revocation_finished(state):
    # Revoked is persisted before cleanup. Wait for its final state and actual secrets;
    # enrollment.key.linux is ciphertext, rendered unusable by removal of the AES key.
    return state.get('state')=='Revoked' and not state.get('deviceId') and not any(
        (DATA/name).exists() or (DATA/name).is_symlink()
        for name in ('device-key.pkcs8','enrollment-aes.key','enrollment.key'))


def connectivity(wait=0):
    checks={}
    for unit in ('ssh.service','tailscaled.service'):
        checks[unit]={'active':run(['systemctl','is-active',unit]).stdout.strip(),'enabled':run(['systemctl','is-enabled',unit]).stdout.strip()}
        if checks[unit]!={'active':'active','enabled':'enabled'}:raise RuntimeError('Unattended remote service not ready')
    until=time.monotonic()+wait
    while True:
        status=json.loads(run(['tailscale','status','--json']).stdout)
        if status.get('BackendState')=='Running' and status.get('Self',{}).get('Online'):break
        if time.monotonic()>=until:raise RuntimeError('Tailscale not online')
        deadline();time.sleep(2)
    checks['tailscale']={'backendState':status['BackendState'],'online':status['Self']['Online'],'keyExpiry':status['Self'].get('KeyExpiry')}
    rc=run(['nmcli','-t','-f','UUID,TYPE,STATE','connection','show','--active'],check=False)
    connections=[]
    if not rc.returncode:
        for line in rc.stdout.splitlines():
            fields=line.split(':')
            if len(fields)!=3 or fields[1] not in ('802-3-ethernet','802-11-wireless','ethernet','wifi'):continue
            out=run(['nmcli','-g','connection.autoconnect,connection.permissions','connection','show',fields[0]]).stdout.splitlines()
            if len(out)<2 or out[0]!='yes' or out[1].strip():raise RuntimeError('Network requires user login')
            connections.append({'type':fields[1],'autoconnect':True,'systemWide':True})
    if not connections: raise RuntimeError('System-wide autoconnect network not established')
    checks['network']=connections
    return checks


def install():
    if os.geteuid()!=0 or not re.fullmatch('[0-9a-f]{32}',IDENTIFIER):raise RuntimeError('Owned root lab required')
    for path in (DATA,Path('/opt/sikkerheit/agent'),Path('/usr/lib/systemd/system')/UNIT,Path('/etc/systemd/system')/UNIT):
        if path.exists() or path.is_symlink():raise RuntimeError('Existing installation refused')
    if run(['dpkg-query','-W','-f=${db:Status-Status}','sikkerheit-agent'],check=False).stdout.strip()=='installed':raise RuntimeError('Package already installed')
    shared=('/opt','/usr','/usr/lib','/var/lib')
    baseline={'bootId':boot(),'connectivity':connectivity(),'sharedModes':{p:oct(Path(p).stat().st_mode&0o7777) for p in shared},
        'sharedOwners':{p:[Path(p).stat().st_uid,Path(p).stat().st_gid] for p in shared},'installed':False}
    save('baseline',baseline)
    keys=json.loads(run([str(HERE/'probe/Sikkerheit.LinuxNativeProbe'),'key-tests',str(HERE/'temporary-keys')]).stdout)
    save('root-key-tests',keys)
    output=HERE/'root-collect.json';run([str(HERE/'publish/Sikkerheit.Agent'),'--collect',str(output)])
    batch=json.loads(output.read_text());save('root-collection',batch)
    save('root-reference',{'checks':compare(batch),'observations':batch['observations']})
    run(['dpkg','--install',str(HERE/SETTINGS['deb'])]);s=active()
    expected=json.loads((HERE/SETTINGS['debProof']).read_text())
    if sha(Path('/usr/lib/systemd/system')/UNIT)!=expected['unitSha256']:raise RuntimeError('Installed unit differs')
    for path,digest in expected['payload'].items():
        target=Path('/opt/sikkerheit/agent')/path
        if target.is_symlink() or sha(target)!=digest or target.stat().st_uid!=0 or target.stat().st_mode&0o022:
            raise RuntimeError('Installed payload differs')
    save('installed',{'service':s,'payloadFilesVerified':len(expected['payload']),'uid':0,'stateDirectoryMode':oct(DATA.stat().st_mode&0o777)})
    spec=importlib.util.spec_from_file_location('owned_service_probe',HERE/'lab_service_probe.py')
    service_probe=importlib.util.module_from_spec(spec);spec.loader.exec_module(service_probe)
    qualified=service_probe.qualify(IDENTIFIER,DATA)
    save('service-profile',qualified)
    save('service-reference',{'checks':compare({'observations':qualified['observations']})})
    gate('enroll')
    incoming=PUBLIC/'enrollment.key'
    st=incoming.lstat()
    if incoming.is_symlink() or st.st_uid!=UID or st.st_mode&0o077:raise RuntimeError('Private incoming lab key required')
    secret=incoming.read_text().strip()
    if not re.fullmatch(r'sikk_[A-Za-z0-9_-]{43}',secret):raise RuntimeError('Invalid lab enrollment format')
    with (DATA/'enrollment.key').open('x') as f:f.write(secret+'\n')
    os.chmod(DATA/'enrollment.key',0o600);incoming.unlink();del secret
    waitstate(lambda s:s.get('deviceId') and s.get('lastScanAt'),300)
    save('first-scan',probe())
    # Actual denials from the existing ordinary user; open without writing any bytes.
    script="import os,sys; p=sys.argv[1]; mode=sys.argv[2];\ntry:\n f=os.open(p,os.O_RDONLY if mode=='read' else os.O_WRONLY);os.close(f);sys.exit(9)\nexcept PermissionError:sys.exit(0)\n"
    checks=[]
    for path,mode in [(str(DATA/'device-key.pkcs8'),'read'),(str(DATA/'enrollment-aes.key'),'read'),(str(DATA/'agent.db'),'read'),('/opt/sikkerheit/agent/appsettings.json','write')]:
        if run(['runuser','-u',USER,'--','/usr/bin/python3','-I','-c',script,path,mode],check=False).returncode!=0:raise RuntimeError('Ordinary user isolation failed')
        checks.append({'path':path,'operation':mode,'denied':True})
    save('ordinary-user-denials',{'checks':checks})
    gate('first-verified')
    before=probe();original=active();pid=int(original['MainPID']);os.kill(pid,signal.SIGKILL)
    until=time.monotonic()+100
    while time.monotonic()<until:
        s=service()
        if s.get('ActiveState')=='active' and s.get('MainPID')!=str(pid) and int(s.get('MainPID','0'))>0:break
        deadline();time.sleep(1)
    else:raise RuntimeError('Native systemd recovery failed')
    waitstate(lambda state:int(state.get('serviceStarts','0'))>before['serviceStarts'],30)
    recovered=probe()
    for key in ('keyThumbprint','cipherSha256','installationId','deviceId'):
        if recovered[key]!=before[key]:raise RuntimeError('Recovery changed identity')
    if int(s['NRestarts'])<=int(original['NRestarts']) or recovered['serviceStarts']<=before['serviceStarts']:raise RuntimeError('No native restart proof')
    save('kill-recovery',{'beforeService':original,'afterService':s,'before':before,'after':recovered})
    save('pre-reboot',{'bootId':boot(),'connectivity':connectivity(),'state':recovered,'service':s})
    gate('reboot')
    phase('await-boot')
    run(['systemctl','reboot']);return


def afterboot():
    old=json.loads((HERE/'pre-reboot.json').read_text())
    if boot()==old['bootId']:raise RuntimeError('Expected a new boot')
    s=active(120)
    waitstate(lambda state:int(state.get('serviceStarts','0'))>old['state']['serviceStarts'],30)
    now=probe()
    for key in ('keyThumbprint','cipherSha256','installationId','deviceId'):
        if now[key]!=old['state'][key]:raise RuntimeError('Reboot changed identity')
    if now['serviceStarts']<=old['state']['serviceStarts'] or not now['decrypts'] or not now['cngEquivalentSigns']:raise RuntimeError('Native boot key/runtime failure')
    save('post-reboot',{'service':s,'state':now,'connectivity':connectivity(wait=120),'nativeAutostart':True})
    gate('postboot-scan')
    fresh_scan();waitstate(lambda s:s.get('lastScanAt'),180);save('second-scan',probe())
    gate('second-verified')
    gate('revoked-on-server')
    # Force a fresh session after the real server revocation, not a local state mutation.
    fresh_scan();waitstate(revocation_finished,180)
    save('network-revocation',{'state':'Revoked','keysRemoved':True,'source':'real_server_response',
        'ciphertextPresent':(DATA/'enrollment.key.linux').exists(),'ciphertextKeyRemoved':True})
    phase('complete')


def cleanup():
    baseline=HERE/'baseline.json'
    if baseline.exists() and (DATA/'.package-owned').is_file() and (DATA/'.package-owned').read_text().strip()=='no.vardahei.sikkerheit.linux-agent':
        run(['dpkg','--purge','sikkerheit-agent'])
    for p in (DATA,Path('/opt/sikkerheit/agent'),Path('/usr/lib/systemd/system')/UNIT):
        if p.exists() or p.is_symlink():raise RuntimeError('Owned cleanup incomplete')
    if baseline.exists():
        b=json.loads(baseline.read_text())
        # A previous package may have owned /opt. Restore only a missing, previously recorded shared ancestor.
        if '/opt' in b['sharedModes'] and not Path('/opt').exists() and not Path('/opt').is_symlink():
            mode=int(b['sharedModes']['/opt'],8);Path('/opt').mkdir(mode=mode);os.chmod('/opt',mode);os.chown('/opt',0,0)
        if {p:oct(Path(p).stat().st_mode&0o7777) for p in b['sharedModes']}!=b['sharedModes']:raise RuntimeError('Shared directory modes changed')
        if 'sharedOwners' in b and {p:[Path(p).stat().st_uid,Path(p).stat().st_gid] for p in b['sharedOwners']}!=b['sharedOwners']:
            raise RuntimeError('Shared directory owners changed')
    if (PUBLIC/'enrollment.key').is_file() and not (PUBLIC/'enrollment.key').is_symlink(): (PUBLIC/'enrollment.key').unlink()
    unit=Path('/etc/systemd/system')/LABUNIT
    if unit.read_text().find(str(HERE/'lab_controller.py'))<0:raise RuntimeError('Foreign controller unit')
    run(['systemctl','disable',LABUNIT]);unit.unlink();run(['systemctl','daemon-reload'])
    run(['systemctl','reset-failed',UNIT],check=False)
    save('cleanup',{'agentRemoved':True,'keysRemoved':True,'unitRemoved':True,'sshActive':run(['systemctl','is-active','ssh']).stdout.strip(),'tailscaleActive':run(['systemctl','is-active','tailscaled']).stdout.strip(),'sharedDirectoryModesPreserved':True})
    if str(HERE)!='/var/lib/sikkerheit-linux-lab-'+IDENTIFIER or HERE.is_symlink():raise RuntimeError('Foreign root work directory')
    shutil.rmtree(HERE)
    target=PUBLIC/'root-directory-removed.json'
    if target.exists() or target.is_symlink():raise RuntimeError('Evidence target already exists')
    with target.open('x') as output:json.dump({'removed':not HERE.exists()},output)
    os.chmod(target,0o600);os.chown(target,UID,UID)


def main():
    os.umask(0o077)
    stage=json.loads(STATE.read_text())['phase'] if STATE.exists() else ('standby' if 'standbySeconds' in SETTINGS else 'prepare')
    try:
        if stage in ('standby','waiting-start'):
            global DEADLINE
            if not RUNTIME.exists():
                DEADLINE=time.time()+SETTINGS['standbySeconds'];RUNTIME.write_text(json.dumps({'standbyDeadline':DEADLINE}))
            gate('start')
            DEADLINE=time.time()+SETTINGS['activeSeconds'];RUNTIME.write_text(json.dumps({'activeDeadline':DEADLINE}))
            install();return 0
        if stage=='prepare':install();return 0
        if stage=='await-boot':deadline();afterboot()
        else:raise RuntimeError('Unexpected controller resume phase')
    except BaseException as error:
        save('failure',{'type':type(error).__name__,'message':str(error),'phase':json.loads(STATE.read_text())['phase'] if STATE.exists() else stage})
        try:cleanup()
        except BaseException as cleanup_error:save('cleanup-failure',{'type':type(cleanup_error).__name__,'message':str(cleanup_error)})
        return 1
    cleanup();return 0


if __name__=='__main__':raise SystemExit(main())
