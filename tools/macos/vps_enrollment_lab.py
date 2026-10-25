"""Owner-operated fresh installed agent to the explicitly approved real VPS; controlled checkpoints, no external key probe."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import ssl
import sys
import time
import urllib.request


def load(name, path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def delivery_checkpoint(values, snapshot, sequence):
    return values.get('state')=='Active' and snapshot['lastAssignedSequence']==sequence and not snapshot['batches'] \
        and int(values.get('rejectedBatchCount','0'))==0 and int(values.get('droppedBatchCount','0'))==0


def main(work):
    if sys.platform!='darwin' or os.geteuid()!=0 or work.is_symlink(): raise ValueError('Local root on selected Mac required')
    work=work.resolve(strict=True);profile=json.loads((work/'profile.json').read_text());ident=profile['identifier']
    owner=int(os.environ.get('SUDO_UID','-1'))
    if not re.fullmatch('[0-9a-f]{32}',ident) or owner<500 or owner!=profile['ownerUid'] or work.stat().st_uid!=owner:
        raise ValueError('Owner mismatch')
    if work.name!='SikkerheitLaunchdLab-'+ident: raise ValueError('Unexpected stage')
    sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    if sha(work/'bundle-manifest.json')!=profile['manifestSha256']: raise ValueError('Manifest changed')
    manifest=json.loads((work/'bundle-manifest.json').read_text())
    for name in ['launchd_lab.py','enrollment_lab.py','system_lab.py','vps_collector_reference.py']:
        if (work/name).is_symlink() or sha(work/name)!=manifest[name]:raise ValueError('Helper changed')
    c=load('vps_launchd',work/'launchd_lab.py');common=load('vps_enrollment',work/'enrollment_lab.py')
    if c.BASE.exists() or c.BASE.is_symlink() or c.PLIST.exists() or c.PLIST.is_symlink() or c.launch_state()['present']:
        raise ValueError('Existing agent installation refused')
    if c.run(['/usr/sbin/pkgutil','--pkg-info',c.LABEL],check=False).returncode==0:raise ValueError('Existing receipt refused')
    common.default_tags_absent(c)
    if (work/'secrets.json').is_symlink() or sha(work/'secrets.json')!=profile['secretsSha256']:raise ValueError('Secret file changed')
    secret=json.loads((work/'secrets.json').read_text())
    origin='https://sikkerheit-vps-mac-lab-20261024.tail12766b.ts.net/'
    if secret['origin']!=origin:raise ValueError('Unexpected real VPS origin')
    before=c.baseline()
    if time.time()-before['bootSeconds']<3600:raise ValueError('Native boot delay has not elapsed')
    if shutil.disk_usage('/private/tmp').free<2*1024**3:raise ValueError('Need 2 GiB temporary space')
    evidence=work/'evidence';evidence.mkdir(mode=0o700)
    control=work/'control';control.mkdir(mode=0o700);os.chown(control,owner,-1)
    root=Path('/private/tmp/sikkerheit-vps-enrollment-'+ident);root.mkdir(mode=0o700);os.umask(0o077)
    checks=[];installed=False;errors=[];parent_existed=c.BASE.parent.exists()
    result={'passed':False,'rootUid':0,'checks':checks,'realVps':True,'productionDataUsed':False,'enrolled':False}
    version=profile.get('configurationVersion',1)
    if version not in (1,2):raise ValueError('Unexpected test protocol')
    expected={'MAC-%03d'%n for n in range(1,11 if version==2 else 9)}
    def record(name,condition=True):
        if not condition:raise RuntimeError('Check failed: '+name)
        checks.append({'name':name,'passed':True})
    def kv():
        with sqlite3.connect(c.DATA/'agent.db') as db:return dict(db.execute('select key,value from kv'))
    def wait(label,predicate,seconds=180):
        until=time.monotonic()+seconds
        while time.monotonic()<until:
            value=predicate()
            if value:return value
            time.sleep(1)
        raise RuntimeError('Timeout: '+label)
    def write(name,value):
        path=evidence/(name+'.json');temp=evidence/(name+'.tmp')
        temp.write_text(json.dumps(value,indent=2)+'\n');temp.chmod(0o600);os.chown(temp,owner,-1);temp.replace(path)
    def checkpoint(phase):
        write('checkpoint',{'phase':phase,'identifier':ident,'snapshot':c.snapshot(),'state':kv().get('state')})
        os.chown(evidence,owner,-1)
    def command(name):
        path=control/(name+'.json')
        if not path.exists():return False
        if path.is_symlink() or path.stat().st_uid!=owner:raise RuntimeError('Control owner changed')
        value=json.loads(path.read_text())
        if value!={'identifier':ident,'command':name}:raise RuntimeError('Unexpected control instruction')
        return True
    def restart(keys):
        c.stop()
        with sqlite3.connect(c.DATA/'agent.db') as db:
            for key in keys:db.execute('delete from kv where key=?',(key,))
        c.run(['/bin/launchctl','bootstrap','system',c.PLIST]);return c.wait_running()
    def absent():
        try:return common.default_tags_absent(c)
        except RuntimeError:return False
    try:
        if profile.get('operatorStartRequired'):
            write('checkpoint',{'phase':'root_ready','identifier':ident,'rootUid':0})
            os.chown(evidence,owner,-1)
            wait('operator ingress activation',lambda:command('start'),seconds=300)
        c.copy_verified(work,root);system=load('vps_system',root/'system_lab.py')
        reference=load('vps_reference',root/'vps_collector_reference.py')
        request=urllib.request.Request(origin+'api/v1/agent/challenges',data=b'{"purpose":"enroll"}',headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(request,context=ssl.create_default_context(),timeout=20) as response:
            record('ordinary_trusted_https_to_real_vps',response.status==201 and 'nonce' in json.load(response))
        package=system.verified_package(root/'Sikkerheit.Agent-0.3.3-osx-arm64-unsigned.pkg');payload=system.package_payload(package)
        record('package_targets_real_vps',json.loads(package.with_suffix('.pkg.json').read_text())['server']==origin)
        c.BASE.parent.mkdir(mode=0o755,parents=True,exist_ok=True);c.BASE.mkdir(mode=0o755)
        (c.BASE/'.vps-enrollment-lab-owner').write_text(ident);installed=True
        c.run(['/usr/sbin/installer','-pkg',package,'-target','/']);pid=c.wait_running()
        record('exact_pkg_payload_installed',system.payload_hashes(c.BASE/'bin')==payload)
        record('installed_system_launchd_root',c.run(['/bin/ps','-o','uid=','-p',pid]).stdout.strip()=='0')
        inbox=c.DATA/'enrollment.key';inbox.write_text(secret['enrollmentKey']);inbox.chmod(0o600)
        wait('first native batch delivered',lambda:delivery_checkpoint(kv(),c.snapshot(),1))
        first=c.snapshot();saved=kv();cipher=sha(c.DATA/'enrollment.key.keychain');device=saved.get('deviceId')
        config=json.loads(saved['configuration'])
        record('real_registration_and_protected_enrollment',bool(device) and not inbox.exists());result['enrolled']=True
        record('v%d_configuration_exact_%d_mac_checks'%(version,len(expected)),config['configSchemaVersion']==version and set(config['activeCheckIds'])==expected
            and (version==1 or config.get('unsupportedCheckIds')==[]))
        c.check_private_files();record('private_root_data_permissions')
        if version==2:write('reference-first',reference.references())
        checkpoint('first_delivered');wait('operator backend verification before second scan',lambda:command('second'),seconds=900)
        old=c.launch_state()['pid'];os.kill(old,signal.SIGKILL);recovered=c.wait_running(old);after=c.snapshot()
        record('sigkill_recovery_keeps_identity_sequence',recovered!=old and after['installationSha256']==first['installationSha256']
            and after['lastAssignedSequence']==1 and after['serviceStarts']>first['serviceStarts'] and after['lastCrashAt'] is not None)
        restart(['lastScanAt','lastCheckInAt'])
        wait('second native batch delivered',lambda:delivery_checkpoint(kv(),c.snapshot(),2))
        record('second_delivery_identity_and_encrypted_key_stable',kv().get('deviceId')==device and sha(c.DATA/'enrollment.key.keychain')==cipher
            and c.snapshot()['installationSha256']==first['installationSha256'])
        if version==2:write('reference-second',reference.references())
        checkpoint('second_delivered');wait('operator real backend revoke',lambda:command('revoke'),seconds=900)
        restart(['lastCheckInAt']);wait('device_revoked processed',lambda:kv().get('state')=='Revoked')
        record('network_revocation_clears_identity_config_queue_keys',not kv().get('deviceId') and not kv().get('configuration')
            and not c.snapshot()['batches'] and absent())
        time.sleep(20);record('revoked_state_stays_terminal',kv().get('state')=='Revoked' and absent())
        checkpoint('revoked');result['passed']=True
    except Exception as error:
        result['errorType']=type(error).__name__;result['failedAfter']=checks[-1]['name'] if checks else 'preflight'
        result['assertion']=str(error)[:240] if isinstance(error,(RuntimeError,ValueError)) else None
    finally:
        def cleanup(name,action):
            try:action()
            except Exception as error:errors.append(name+':'+type(error).__name__)
        if installed:
            cleanup('stop_own_agent',c.stop)
            if not errors and not absent():
                def keys():
                    if (c.BASE/'.vps-enrollment-lab-owner').read_text()!=ident:raise RuntimeError('Owner marker changed')
                    with sqlite3.connect(c.DATA/'agent.db') as db:
                        db.execute("insert into kv(key,value) values('state','Revoked') on conflict(key) do update set value=excluded.value")
                    c.run(['/bin/launchctl','bootstrap','system',c.PLIST]);wait('own executable cleanup',absent,seconds=40);c.stop()
                cleanup('own_original_executable_key_cleanup',keys)
            if not errors:cleanup('uninstall_own_payload',lambda:c.run(['/bin/sh',root/'uninstall.sh']))
            if not errors:
                def purge():
                    if (c.BASE/'.vps-enrollment-lab-owner').read_text()!=ident:raise RuntimeError('Owner marker changed')
                    shutil.rmtree(c.BASE)
                    if not parent_existed:c.BASE.parent.rmdir()
                cleanup('purge_own_data',purge)
        after=c.baseline();write('before',before);write('after',after)
        result['baselineChanged']=[k for k in before if before[k]!=after[k]]
        result['cleanupError']=errors or None;result['ownInstallationRemoved']=not c.BASE.exists() and not c.PLIST.exists() and not c.launch_state()['present']
        if not errors:shutil.rmtree(root)
        result['rootDirectoryRemoved']=not root.exists();result['passed']=result['passed'] and not errors and not result['baselineChanged'] and result['ownInstallationRemoved']
        write('result',result);os.chown(evidence,owner,-1)
    print(json.dumps(result));return 0 if result['passed'] else 1


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True)
    raise SystemExit(main(p.parse_args().work))
