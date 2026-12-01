"""Scoped SSH macOS qualification: frozen user-mode payloads, temporary approved keys, no service install."""
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/macos-mini-20261023'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-mac-mini']
PYTHON = '/opt/homebrew/bin/python3'
DOTNET = '/Users/oleksandr/.dotnet/dotnet'


def save(name, value):
    with (WORK / (name + '.json')).open('x') as out: json.dump(value, out, indent=2)
    (WORK / (name + '.json')).chmod(0o600)


def command(args, phase, data=None, timeout=120):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    for stream, content in [('stdout', result.stdout), ('stderr', result.stderr)]:
        path = WORK / (phase + '.' + stream + '.private')
        with path.open('xb') as out: out.write(content)
        path.chmod(0o600)
    if result.returncode: raise ValueError('phase_failed_' + phase)
    return result


def freeze():
    source = WORK / 'source'
    source.mkdir(mode=0o700)
    for folder in ['src/Agent/Sikkerheit.Agent', 'src/Agent/Sikkerheit.Agent.Collectors', 'src/Sikkerheit.Contracts',
                   'development-package/specs', 'tools/macos/NetworkLab']:
        shutil.copytree(ROOT / folder, source / folder, ignore=shutil.ignore_patterns('bin', 'obj', '.DS_Store'))
    for name in ['Directory.Build.props', 'Directory.Packages.props', 'global.json']:
        shutil.copyfile(ROOT / name, source / name)
    shared = source / 'tests/Sikkerheit.Agent.Tests/Support'
    shared.mkdir(mode=0o700, parents=True)
    shutil.copyfile(ROOT / 'tests/Sikkerheit.Agent.Tests/Support/FakeServer.cs', shared / 'FakeServer.cs')
    (source / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    records = {str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest()
               for p in source.rglob('*') if p.is_file()}
    identifier = uuid.uuid4().hex
    save('profile', {'sshAlias': 'vardahei-mac-mini', 'remoteRoot': '/private/tmp/sikkerheit-mac-mini-' + identifier,
        'identifier': identifier, 'keychainNamespace': 'no.vardahei.sikkerheit.lab.' + identifier,
        'createdAt': datetime.now(timezone.utc).isoformat(), 'productionInstallation': False,
        'temporaryKeychainEntriesApproved': True, 'systemKeychainApproved': False})
    save('source-manifest', {'files': records, 'frozenFiles': len(records), 'externalPackageSources': False})
    print(json.dumps({'frozenFiles': len(records), 'remoteRoot': read_profile()['remoteRoot']}))


def read_profile(): return json.loads((WORK / 'profile.json').read_text())


def build():
    source = WORK / 'source'
    for kind, project in [('agent', 'src/Agent/Sikkerheit.Agent/Sikkerheit.Agent.csproj'),
                          ('network', 'tools/macos/NetworkLab/NetworkLab.csproj')]:
        # Runtime already exists on the target; publish native SQLite with no new runtime installation.
        args = [DOTNET, 'publish', str(source / project), '-c', 'Release', '-r', 'osx-arm64', '--self-contained', 'false',
                '--disable-build-servers', '-p:UseSharedCompilation=false', '-m:1', '-p:UseAppHost=false',
                '-p:RuntimeIdentifiers=osx-arm64', '-p:NuGetAudit=false',
                '-p:NuGetLockFilePath=obj/mini.lock.json', '--configfile', str(source / 'NuGet.Config'),
                '-o', str(WORK / 'payload' / kind), '-v:q', '--nologo']
        phase = 'publish-' + kind
        if (WORK / (phase + '.stdout.private')).exists(): phase += '-' + str(time.time_ns())
        command(args, phase, timeout=240)
    payload = WORK / 'payload'
    files = {str(p.relative_to(payload)): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in payload.rglob('*') if p.is_file()}
    profile = read_profile()
    (payload / 'lab-owner.json').write_text(json.dumps(profile, indent=2))
    files['lab-owner.json'] = hashlib.sha256((payload / 'lab-owner.json').read_bytes()).hexdigest()
    save('payload-manifest', {'files': files, 'rid': 'osx-arm64', 'selfContained': False, 'requiresRuntime': '10.0.0',
        'remoteExistingRuntime': '10.0.12', 'installedDependencies': False, 'signed': False, 'serviceInstalled': False})
    with tarfile.open(WORK / 'payload.tar.gz', 'w:gz') as archive:
        for path in sorted(payload.rglob('*')):
            if path.is_symlink(): raise ValueError('payload_symlink_refused')
            if path.is_file(): archive.add(path, arcname=str(path.relative_to(payload)), recursive=False)
    save('build-result', {'files': len(files), 'archiveBytes': (WORK / 'payload.tar.gz').stat().st_size,
        'archiveSha256': hashlib.sha256((WORK / 'payload.tar.gz').read_bytes()).hexdigest(), 'externalPackageSources': False})
    print(json.dumps(json.loads((WORK / 'build-result.json').read_text())))


BASELINE = r'''
def baseline():
 def run(args):
  r=subprocess.run(args,capture_output=True,timeout=20)
  return {'exitCode':r.returncode,'stdout':r.stdout.decode(errors='replace'),'stderr':r.stderr.decode(errors='replace')}
 watched=[pathlib.Path('/Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist'),
  pathlib.Path('/Library/Application Support/Sikkerheit/Agent/bin/Sikkerheit.Agent'),
  pathlib.Path('/Library/Application Support/Sikkerheit/Agent/data')]
 files={str(p):{'exists':p.exists(),'sha256':hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and os.access(p,os.R_OK) else None} for p in watched}
 definitions={}
 for directory in [pathlib.Path('/Library/LaunchDaemons'),pathlib.Path.home()/'Library/LaunchAgents']:
  for p in directory.glob('*.plist'):
   if p.is_file() and os.access(p,os.R_OK):definitions[str(p)]=hashlib.sha256(p.read_bytes()).hexdigest()
 return {'agentPaths':files,'serviceDefinitions':definitions,'boot':run(['/usr/sbin/sysctl','-n','kern.boottime']),
  'proxy':run(['/usr/sbin/scutil','--proxy']),'receipts':run(['/usr/sbin/pkgutil','--pkgs']),
  'keychainSearchList':run(['/usr/bin/security','list-keychains','-d','user']),
  'launchJobs':run(['/bin/launchctl','list'])}
'''


def transfer():
    profile = read_profile()
    manifest = json.loads((WORK / 'payload-manifest.json').read_text())['files']
    code = r'''
import sys,os,pathlib,hashlib,json,tarfile,io,subprocess,shutil
os.umask(0o077)
''' + BASELINE + '\n' + f'''
root=pathlib.Path({profile['remoteRoot']!r})
if root.exists() or root.is_symlink():raise ValueError('new_lab_directory_required')
if shutil.disk_usage('/private/tmp').free<1024**3:raise ValueError('insufficient_disk_reserve')
before=baseline();root.mkdir(mode=0o700)
archive=sys.stdin.buffer.read(128*1024*1024+1)
if len(archive)>128*1024*1024:raise ValueError('archive_too_large')
if hashlib.sha256(archive).hexdigest()!={hashlib.sha256((WORK/'payload.tar.gz').read_bytes()).hexdigest()!r}:raise ValueError('archive_transfer_hash')
with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as t:
 for m in t.getmembers():
  p=pathlib.Path(m.name)
  if p.is_absolute() or '..' in p.parts or not m.isfile():raise ValueError('unsafe_lab_archive')
 t.extractall(root,filter='data')
expected={manifest!r}
for name,digest in expected.items():
 if hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest:raise ValueError('transferred_payload_changed')
(root/'before.json').write_text(json.dumps(before,indent=2))
print(json.dumps({{'root':str(root),'filesVerified':len(expected),'baseline':before}}))
'''
    # Python source is carried in a quoted -c argument; archive bytes remain stdin, with no shell interpolation.
    import shlex
    result = command([*SSH, PYTHON + ' -c ' + shlex.quote(code)], 'transfer', data=(WORK / 'payload.tar.gz').read_bytes())
    value = json.loads(result.stdout)
    save('remote-before', value['baseline'])
    print(json.dumps({k: v for k, v in value.items() if k != 'baseline'}))


def attempt_name(value):
    if value and not re.fullmatch('[a-z0-9-]{1,40}', value):
        raise ValueError('invalid_attempt_label')
    return 'attempt-' + value if value else ''


def run_code(profile, label=''):
    folder = attempt_name(label)
    return r'''
import sys,os,pathlib,json,subprocess,signal,time,hashlib
''' + BASELINE + '\n' + f'''
os.umask(0o077)
root=pathlib.Path({profile['remoteRoot']!r});owner=json.loads((root/'lab-owner.json').read_text())
if owner['identifier']!={profile['identifier']!r}:raise ValueError('foreign_lab_refused')
output=root/{folder!r} if {bool(folder)!r} else root
if {bool(folder)!r}:output.mkdir(mode=0o700)
(output/'attempt-before.json').write_text(json.dumps(baseline(),indent=2))
dotnet='/Users/vardahei/.dotnet/dotnet'
env=dict(os.environ);env['SIKKERHEIT_MAC_LAB_NAMESPACE']={profile['keychainNamespace']!r}
env['DOTNET_CLI_TELEMETRY_OPTOUT']='1';env['DOTNET_EnableDiagnostics']='0'
commands=[('collect',[dotnet,str(root/'agent/Sikkerheit.Agent.dll'),'--collect',str(output/'collection.json')],90),
 ('keys',[dotnet,str(root/'agent/Sikkerheit.Agent.dll'),'--keychain-self-test',{profile['identifier']!r}],90),
 ('network',[dotnet,str(root/'network/Sikkerheit.MacNetworkLab.dll'),str(output/'network-result')],240),
 ('key-cleanup',[dotnet,str(root/'network/Sikkerheit.MacNetworkLab.dll'),'--keychain-cleanup',{profile['keychainNamespace']!r}],30)]
results=[]
for name,args,timeout in commands:
 process=subprocess.Popen(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
 try:
  stdout,stderr=process.communicate(timeout=timeout)
 except subprocess.TimeoutExpired:
  os.killpg(process.pid,signal.SIGTERM)
  try:stdout,stderr=process.communicate(timeout=10)
  except subprocess.TimeoutExpired:
   os.killpg(process.pid,signal.SIGKILL);stdout,stderr=process.communicate()
 (output/(name+'.stdout.private')).write_bytes(stdout);(output/(name+'.stderr.private')).write_bytes(stderr)
 results.append({{'stage':name,'exitCode':process.returncode}})
(output/'run-results.json').write_text(json.dumps(results,indent=2))
print(json.dumps({{'results':results,'networkResult':json.loads((output/'network-result/result.json').read_text()) if (output/'network-result/result.json').exists() else None}}))
'''


def run(label=''):
    code = run_code(read_profile(), label)
    import shlex
    suffix = '-' + label if label else ''
    result = command([*SSH, PYTHON + ' -c ' + shlex.quote(code)], 'run' + suffix, timeout=480)
    value = json.loads(result.stdout)
    save('remote-run' + suffix, value)
    print(json.dumps({'results': value['results'], 'networkPassed': (value['networkResult'] or {}).get('passed'),
                      'networkChecks': (value['networkResult'] or {}).get('total'),
                      'keychainCleanup': (value['networkResult'] or {}).get('keychainCleanup')}))


def prepare_gui():
    """Prepare an owner-invoked Terminal run; never unlock Keychain or launch a GUI session remotely."""
    profile = read_profile()
    import shlex
    script = run_code(profile, 'gui')
    code = f'''
import json,os,pathlib,hashlib
os.umask(0o077)
root=pathlib.Path({profile['remoteRoot']!r})
if json.loads((root/'lab-owner.json').read_text())['identifier']!={profile['identifier']!r}:raise ValueError('foreign_lab_refused')
expected={json.loads((WORK/'payload-manifest.json').read_text())['files']!r}
for name,digest in expected.items():
 if hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest:raise ValueError('payload_changed')
path=root/'owner-terminal-run.py'
with path.open('x') as output:output.write({script!r})
path.chmod(0o700)
print(json.dumps({{'script':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'executed':False}}))
'''
    result = command([*SSH, PYTHON + ' -c ' + shlex.quote(code)], 'prepare-gui')
    save('prepare-gui', json.loads(result.stdout))
    print('Owner Terminal runner prepared; no test or Keychain unlock started.')


def collect_evidence(label=''):
    profile = read_profile()
    folder = attempt_name(label)
    import shlex
    code = r'''
import sys,os,pathlib,hashlib,json,subprocess,tarfile,io
''' + BASELINE + '\n' + f'''
root=pathlib.Path({profile['remoteRoot']!r})
if json.loads((root/'lab-owner.json').read_text())['identifier']!={profile['identifier']!r}:raise ValueError('foreign_lab_refused')
base=root/{folder!r} if {bool(folder)!r} else root
after=baseline();(base/'after.json').write_text(json.dumps(after,indent=2))
stream=io.BytesIO()
with tarfile.open(fileobj=stream,mode='w:gz') as t:
 for p in base.rglob('*'):
  rel=p.relative_to(base)
  if p.is_file() and rel.parts[0] not in ('agent','network'):t.add(p,arcname=str(rel),recursive=False)
sys.stdout.buffer.write(stream.getvalue())
'''
    suffix = '-' + label if label else ''
    result = command([*SSH, PYTHON + ' -c ' + shlex.quote(code)], 'evidence' + suffix, timeout=120)
    target = WORK / ('evidence' + suffix)
    target.mkdir(mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(result.stdout), mode='r:gz') as archive:
        for item in archive.getmembers():
            path = Path(item.name)
            if path.is_absolute() or '..' in path.parts or not item.isfile(): raise ValueError('unsafe_evidence')
        archive.extractall(target, filter='data')
    print('Private macOS mini evidence saved locally.')


def cleanup():
    profile = read_profile()
    # Do not remove the only copy of evidence or a still-running owner attempt.
    evidence = WORK / 'evidence-gui'
    stages = json.loads((evidence / 'run-results.json').read_text())
    if any(stage['exitCode'] != 0 for stage in stages): raise ValueError('qualification_incomplete')
    if not json.loads((evidence / 'network-result/result.json').read_text())['keychainCleanup']:
        raise ValueError('gui_key_cleanup_unconfirmed')
    import shlex
    code = r'''
import os,pathlib,json,subprocess,hashlib,shutil,re
''' + BASELINE + '\n' + f'''
root=pathlib.Path({profile['remoteRoot']!r})
if not re.fullmatch('/private/tmp/sikkerheit-mac-mini-[a-f0-9]{{32}}',str(root)) or root.is_symlink():raise ValueError('unsafe_cleanup_path')
if json.loads((root/'lab-owner.json').read_text())['identifier']!={profile['identifier']!r}:raise ValueError('foreign_lab_refused')
processes=subprocess.run(['/bin/ps','-axo','pid=,command='],capture_output=True,text=True,check=True,timeout=20).stdout.splitlines()
for line in processes:
 parts=line.strip().split(None,1)
 if len(parts)!=2:continue
 cmd=parts[1]
 if any(cmd.startswith(exe+' '+str(root)+'/') for exe in ['/Users/vardahei/.dotnet/dotnet','/opt/homebrew/bin/python3']):raise ValueError('owned_process_still_running')
env=dict(os.environ);env['SIKKERHEIT_MAC_LAB_NAMESPACE']={profile['keychainNamespace']!r}
result=subprocess.run(['/Users/vardahei/.dotnet/dotnet',str(root/'network/Sikkerheit.MacNetworkLab.dll'),
 '--keychain-cleanup',{profile['keychainNamespace']!r}],env=env,capture_output=True,text=True,timeout=30)
if result.returncode:raise ValueError('key_cleanup_failed')
keys=json.loads(result.stdout)
if not keys.get('ownLabKeysRemoved'):raise ValueError('key_cleanup_unconfirmed')
after=baseline()
shutil.rmtree(root)
print(json.dumps({{'remoteDirectoryRemoved':not root.exists(),'ownedProcessesRemaining':0,'keychain':keys,'baseline':after}}))
'''
    result = command([*SSH, PYTHON + ' -c ' + shlex.quote(code)], 'cleanup', timeout=90)
    value = json.loads(result.stdout)
    before = json.loads((WORK / 'remote-before.json').read_text())
    value['baselineChanged'] = [k for k in before if k != 'launchJobs' and before[k] != value['baseline'][k]]
    save('cleanup', value)
    print(json.dumps({k: v for k, v in value.items() if k != 'baseline'}))


if __name__ == '__main__':
    os.umask(0o077)
    action = sys.argv[1]
    if action in ['run', 'evidence']:
        {'run': run, 'evidence': collect_evidence}[action](sys.argv[2] if len(sys.argv) > 2 else '')
    else:
        {'freeze': freeze, 'build': build, 'transfer': transfer, 'prepare-gui': prepare_gui, 'cleanup': cleanup}[action]()
