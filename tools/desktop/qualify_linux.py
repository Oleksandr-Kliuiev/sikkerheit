"""Approved UI-only check in the existing hermes desktop. No installation, sudo, settings or external API calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import uuid

OPTIONS = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no', '-o', 'AddKeysToAgent=no', '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o', 'ConnectTimeout=10']


def run(payload, parent):
    identifier = uuid.uuid4().hex
    work = parent / ('linux-native-' + identifier); work.mkdir(mode=0o700)

    def command(args, phase, data=None, timeout=120):
        result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout)
        (work / (phase + '.stdout')).write_text(result.stdout); (work / (phase + '.stderr')).write_text(result.stderr)
        if result.returncode:
            raise RuntimeError('UI_lab_phase_failed_' + phase)
        return result.stdout.strip()

    def remote(code, phase, timeout=120):
        return command(['ssh', *OPTIONS, 'hermes', 'python3 -I -'], phase, code, timeout)

    files = {}
    with tarfile.open(work / 'payload.tar.gz', 'w:gz') as archive:
        for path in sorted(payload.rglob('*')):
            if path.is_symlink(): raise ValueError('Linked payload refused')
            if not path.is_file(): continue
            name = path.relative_to(payload).as_posix()
            if not re.fullmatch(r'[A-Za-z0-9_./-]+', name): raise ValueError('Unexpected payload name')
            files[name] = hashlib.sha256(path.read_bytes()).hexdigest(); archive.add(path, arcname='app/' + name)
    (work / 'manifest.json').write_text(json.dumps(files, indent=2) + '\n')
    root = remote("import os,tempfile,json\nassert os.getuid()!=0\np=tempfile.mkdtemp(prefix='SikkerheitDesktop-" + identifier + "-')\nos.chmod(p,0o700)\nopen(p+'/owner.txt','x').write('" + identifier + "')\nprint(p)", 'stage')
    if not re.fullmatch(r'/tmp/SikkerheitDesktop-' + identifier + r'-[A-Za-z0-9_]+', root): raise RuntimeError('Unexpected stage')
    (work / 'remote.json').write_text(json.dumps({'root': root, 'identifier': identifier, 'host': 'hermes'}, indent=2))
    try:
        for name in ('payload.tar.gz', 'manifest.json'):
            command(['scp', *OPTIONS, str(work / name), 'hermes:' + root + '/' + name], 'upload-' + name, timeout=180)
        code = 'ROOT=' + repr(root) + '\nMANIFEST_SHA=' + repr(hashlib.sha256((work / 'manifest.json').read_bytes()).hexdigest()) + '\nARCHIVE_SHA=' + repr(hashlib.sha256((work / 'payload.tar.gz').read_bytes()).hexdigest()) + '\n' + r'''
import os,json,hashlib,subprocess,tarfile,time,signal
from pathlib import Path
root=Path(ROOT)
assert os.getuid()!=0 and root.stat().st_uid==os.getuid() and root.stat().st_mode&0o777==0o700
assert hashlib.sha256((root/'payload.tar.gz').read_bytes()).hexdigest()==ARCHIVE_SHA
assert hashlib.sha256((root/'manifest.json').read_bytes()).hexdigest()==MANIFEST_SHA
with tarfile.open(root/'payload.tar.gz') as archive:
 for item in archive:
  assert item.isfile() and item.name.startswith('app/') and '..' not in Path(item.name).parts
 archive.extractall(root,filter='data')
for name,digest in json.loads((root/'manifest.json').read_text()).items():
 assert hashlib.sha256((root/'app'/name).read_bytes()).hexdigest()==digest
def baseline():
 return {'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'files':{p:hashlib.sha256(Path(p).read_bytes()).hexdigest() if Path(p).is_file() else None for p in ['/etc/passwd','/etc/group','/usr/lib/systemd/system/sikkerheit-agent.service','/etc/systemd/system/sikkerheit-agent.service']}}
before=baseline()
entries=subprocess.run(['loginctl','list-sessions','--no-legend'],capture_output=True,text=True,check=True).stdout.splitlines()
sessions=[line.split()[0] for line in entries if len(line.split())>=4 and line.split()[1]==str(os.getuid()) and line.split()[3]!='-']
assert sessions
state=subprocess.run(['loginctl','show-session',sessions[0],'-p','Active','-p','LockedHint','-p','Type','-p','User'],capture_output=True,text=True,check=True).stdout
assert 'Active=yes' in state and 'LockedHint=no' in state
settings=subprocess.run(['systemctl','--user','show-environment'],capture_output=True,text=True,check=True).stdout
allowed={'DISPLAY','WAYLAND_DISPLAY','DBUS_SESSION_BUS_ADDRESS','XDG_RUNTIME_DIR','XAUTHORITY','XDG_CURRENT_DESKTOP'}
env=dict(os.environ)
for line in settings.splitlines():
 if '=' in line and line.split('=',1)[0] in allowed:
  key,value=line.split('=',1);env[key]=value
assert env.get('DBUS_SESSION_BUS_ADDRESS') and (env.get('DISPLAY') or env.get('WAYLAND_DISPLAY'))
exe=str(root/'app/Sikkerheit.Agent.Desktop')
verify=subprocess.run([exe,'--verify-ui',str(root/'screens')],env=env,capture_output=True,text=True,timeout=180)
(root/'verify.stderr').write_text(verify.stderr)
result=json.loads((root/'screens/result.json').read_text());result['exitCode']=verify.returncode
live=None
try:
 with (root/'live.stderr').open('w') as error:
  live=subprocess.Popen([exe,'--verify-live',str(root/'live')],env=env,stdout=subprocess.DEVNULL,stderr=error,start_new_session=True)
  deadline=time.monotonic()+10
  while not(root/'live/live.json').is_file() and live.poll() is None and time.monotonic()<deadline:time.sleep(.2)
  live_result=json.loads((root/'live/live.json').read_text())
  second=subprocess.run([exe],env=env,capture_output=True,text=True,timeout=8)
  introspect=subprocess.run(['gdbus','introspect','--session','--dest','no.vardahei.sikkerheit.desktop','--object-path','/StatusNotifierItem'],env=env,capture_output=True,text=True,timeout=5)
  (root/'introspection.txt').write_text(introspect.stdout+introspect.stderr)
  live.wait(timeout=25)
  result['live']=dict(live_result,exitCode=live.returncode,secondLaunchExit=second.returncode,dbusIntrospectionExit=introspect.returncode)
finally:
 if live and live.poll() is None:live.terminate();live.wait(timeout=5)
result['protectedBaselinePreserved']=before==baseline();result['uid']=os.getuid();result['desktop']=env.get('XDG_CURRENT_DESKTOP');result['session']=state
(root/'qualification.json').write_text(json.dumps(result,indent=2))
with tarfile.open(root/'evidence.tar.gz','w:gz') as archive:
 for name in ('screens','live','qualification.json','verify.stderr','live.stderr','introspection.txt'):
  if (root/name).exists():archive.add(root/name,arcname=name)
print(json.dumps(result))
'''
        result = json.loads(remote(code, 'native', timeout=230))
        command(['scp', *OPTIONS, 'hermes:' + root + '/evidence.tar.gz', str(work / 'evidence.tar.gz')], 'download', timeout=120)
        with tarfile.open(work / 'evidence.tar.gz') as archive:
            if any(m.issym() or m.islnk() or '..' in Path(m.name).parts or Path(m.name).is_absolute() for m in archive): raise RuntimeError('Unexpected evidence archive')
            archive.extractall(work / 'evidence', filter='data')
        (work / 'qualification.json').write_text(json.dumps(result, indent=2))
        return work, result
    finally:
        code = 'from pathlib import Path\nimport os,shutil\np=Path(' + repr(root) + ')\n'
        code += "assert p.name.startswith('SikkerheitDesktop-" + identifier + "-') and not p.is_symlink() and p.stat().st_uid==os.getuid()\n"
        code += "assert (p/'owner.txt').read_text()==" + repr(identifier) + "\nassert not any(x.is_symlink() for x in p.rglob('*'))\n"
        code += "for x in Path('/proc').glob('[0-9]*/exe'):\n try: target=os.readlink(x)\n except OSError: continue\n assert not target.startswith(str(p)+'/')\nshutil.rmtree(p)\nprint('removed')"
        remote(code, 'cleanup')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True); parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--run', action='store_true'); args = parser.parse_args(); os.umask(0o077)
    if not args.run: print(json.dumps({'host': 'hermes', 'mode': 'plan', 'requiresPriorApproval': True})); raise SystemExit(0)
    work, result = run(args.payload.resolve(strict=True), args.work.resolve(strict=True))
    print(json.dumps({'work': str(work), **result}))
    live = result.get('live', {})
    if (result['exitCode'] != 0 or result['findings'] or not result['protectedBaselinePreserved'] or not live.get('visible') or
        live.get('exitCode') != 0 or live.get('secondLaunchExit') != 0 or not live.get('compactAgain') or not (live.get('statusNotifier') or live.get('xEmbed')) or
        live.get('statusNotifier') and live.get('dbusIntrospectionExit') != 0): raise SystemExit(1)
