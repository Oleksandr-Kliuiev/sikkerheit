"""Owned Windows/macOS six-check labs. No OS settings, service installation, cloud accounts or production contacts."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/platform-six-20261023'
OPTIONS = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=15']


def save(name, value):
    with (WORK / (name + '.json')).open('x') as f: json.dump(value, f, indent=2)


def command(args, phase, data=None, timeout=120):
    if (WORK / (phase + '.stdout.private')).exists(): phase += '-' + str(time.time_ns())
    r = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    for stream, content in [('stdout', r.stdout), ('stderr', r.stderr)]:
        (WORK / (phase + '.' + stream + '.private')).write_bytes(content)
    if r.returncode: raise ValueError('failed_' + phase)
    return r.stdout


def ps(code, phase):
    encoded = base64.b64encode(("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + code).encode('utf-16le')).decode()
    return command(['ssh', *OPTIONS, 'windows-tailscale',
        'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + encoded], phase)


def mac(code, phase, data=None):
    return command(['ssh', *OPTIONS, 'vardahei-mac-mini', '/opt/homebrew/bin/python3 -c ' + shlex.quote(code)], phase, data)


def profile(): return json.loads((WORK / 'profile.json').read_text())


def prepare():
    ident = uuid.uuid4().hex
    value = {'identifier': ident, 'windowsRoot': 'C:\\ProgramData\\SikkerheitLabAccess\\pipeline-tailscale-' + ident,
        'macRoot': '/private/tmp/sikkerheit-six-' + ident, 'durationSeconds': 1800,
        'osSettingsChanges': False, 'vpsOrM365': False, 'keychainUsed': False, 'cngUsed': False}
    save('profile', value)
    for platform, rid in [('windows', 'win-x64'), ('macos', 'osx-arm64')]:
        payload = WORK / 'qualified' / ('probe-' + rid)
        files = {p.relative_to(payload).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in payload.rglob('*') if p.is_file()}
        if any(p.is_symlink() for p in payload.rglob('*')): raise ValueError('symlink_refused')
        if platform == 'windows':
            with zipfile.ZipFile(WORK / 'windows.zip', 'x', compression=zipfile.ZIP_DEFLATED) as z:
                for name in files: z.write(payload / name, name)
        else:
            with tarfile.open(WORK / 'macos.tar.gz', 'w:gz') as z:
                for name in files: z.add(payload / name, arcname=name, recursive=False)
        save(platform + '-manifest', {'files': files})
    print('Two native payloads prepared with separate owned directories.')


def start_windows():
    p = profile(); root = p['windowsRoot']; ident = p['identifier']
    value = ps("$r='" + root + "';if(Test-Path $r){throw 'New root required'};$parent=Split-Path $r;$new=-not(Test-Path $parent);"
        "New-Item -ItemType Directory -Path $r|Out-Null;icacls $r /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;"
        "if($LASTEXITCODE -ne 0){throw 'ACL required'};@{parentCreated=$new}|ConvertTo-Json", 'windows-create')
    save('windows-created', json.loads(value.decode('utf-8-sig')))
    for source, name in [(WORK / 'windows.zip', 'payload.zip'), (WORK / 'windows-manifest.json', 'manifest.json'),
        (WORK / 'profile.json', 'lab-owner.json'), (ROOT / 'tools/windows-lab/TailscaleBaseline.ps1', 'Baseline.ps1')]:
        command(['scp', *OPTIONS, str(source), 'windows-tailscale:' + root.replace('\\', '/') + '/' + name], 'windows-upload-' + name, timeout=180)
    worker = r'''
$ErrorActionPreference='Stop'
$r='__ROOT__'
$result=@{passed=$false}
try {
 if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM required'}
 $env:DOTNET_EnableDiagnostics='0';$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
 & 'C:\Program Files\dotnet\dotnet.exe' ($r+'\payload\Sikkerheit.NativeProbe.dll') resource ($r+'\run') *> ($r+'\worker.private.log')
 $result.exitCode=$LASTEXITCODE;$result.passed=($LASTEXITCODE -eq 0)
}finally{$result|ConvertTo-Json|Set-Content ($r+'\worker-result.json') -Encoding UTF8}
'''.replace('__ROOT__', root)
    code = "$r='" + root + "';. ($r+'\\Baseline.ps1');Get-TailscaleLabBaseline|ConvertTo-Json -Depth 12|Set-Content ($r+'\\before.json') -Encoding UTF8;"
    code += "Add-Type -AssemblyName System.IO.Compression.FileSystem;[IO.Compression.ZipFile]::ExtractToDirectory(($r+'\\payload.zip'),($r+'\\payload'));"
    code += "$m=Get-Content ($r+'\\manifest.json') -Raw|ConvertFrom-Json;foreach($f in $m.files.PSObject.Properties){if((Get-FileHash ($r+'\\payload\\'+$f.Name)).Hash.ToLowerInvariant() -ne $f.Value){throw 'Payload mismatch'}};"
    code += "$script=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.b64encode(worker.encode()).decode() + "'));Set-Content ($r+'\\worker.ps1') $script -Encoding UTF8;"
    code += "$name='Sikkerheit-Tailscale-Lab-" + ident + "';if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'Foreign task refused'};"
    code += "$a=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe') -Argument ('-NoProfile -ExecutionPolicy Bypass -File '+$r+'\\worker.ps1') -WorkingDirectory $r;"
    code += "$s=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 40) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries;Register-ScheduledTask -TaskName $name -Action $a -Settings $s -User SYSTEM -RunLevel Highest|Out-Null;Start-ScheduledTask -TaskName $name;@{started=$true;durationSeconds=1800}|ConvertTo-Json"
    ps(code, 'windows-start')
    print('Windows owned SYSTEM resource lab started for 30 minutes.')


def start_macos():
    p = profile(); root = p['macRoot']
    sys.path.insert(0, str(ROOT / 'tools/macos')); from mini_lab import BASELINE
    worker = 'import os,pathlib,subprocess,json,hashlib\n' + BASELINE + f'''
root=pathlib.Path({root!r});os.umask(0o077)
result={{'passed':False}}
try:
 with (root/'worker.stdout.private').open('xb') as out,(root/'worker.stderr.private').open('xb') as err:
  result['exitCode']=subprocess.run(['/Users/vardahei/.dotnet/dotnet',str(root/'payload/Sikkerheit.NativeProbe.dll'),'resource',str(root/'run')],stdout=out,stderr=err,timeout=2100).returncode
 result['passed']=result['exitCode']==0
finally:
 (root/'worker-result.json').write_text(json.dumps(result))
 (root/'after.json').write_text(json.dumps(baseline(),indent=2))
'''
    code = 'import os,pathlib,subprocess,json,hashlib,tarfile,io,shutil\n' + BASELINE + f'''
os.umask(0o077);root=pathlib.Path({root!r})
if root.exists() or root.is_symlink():raise ValueError('New root required')
if shutil.disk_usage('/private/tmp').free<1024**3:raise ValueError('Disk reserve required')
root.mkdir(mode=0o700);(root/'before.json').write_text(json.dumps(baseline(),indent=2));(root/'lab-owner.json').write_text({json.dumps(p)!r})
blob=__import__('sys').stdin.buffer.read(64*1024*1024+1)
if len(blob)>64*1024*1024:raise ValueError('Archive bound')
if hashlib.sha256(blob).hexdigest()!={hashlib.sha256((WORK/'macos.tar.gz').read_bytes()).hexdigest()!r}:raise ValueError('Archive mismatch')
payload=root/'payload';payload.mkdir()
with tarfile.open(fileobj=io.BytesIO(blob),mode='r:gz') as a:
 for m in a.getmembers():
  if pathlib.Path(m.name).is_absolute() or '..' in pathlib.Path(m.name).parts or not m.isfile():raise ValueError('Unsafe archive')
 a.extractall(payload,filter='data')
expected={json.loads((WORK/'macos-manifest.json').read_text())['files']!r}
for name,digest in expected.items():
 if hashlib.sha256((payload/name).read_bytes()).hexdigest()!=digest:raise ValueError('Payload mismatch')
(root/'worker.py').write_text({worker!r})
with (root/'launcher.private.log').open('xb') as log:
 child=subprocess.Popen(['/opt/homebrew/bin/python3',str(root/'worker.py')],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
(root/'worker-pid.json').write_text(json.dumps({{'pid':child.pid}}))
print(json.dumps({{'started':True,'durationSeconds':1800,'keychainUsed':False}}))
'''
    mac(code, 'macos-start', (WORK / 'macos.tar.gz').read_bytes())
    print('macOS owned user resource lab started for 30 minutes; no Keychain access.')


def status():
    p = profile(); root = p['windowsRoot']
    code = "$r='" + root + "';$name='Sikkerheit-Tailscale-Lab-" + p['identifier'] + "';$task=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue;"
    code += "$result=@{taskState=if($task){[string]$task.State}else{'absent'}};foreach($name in @('worker-result','run\\resource-started','run\\resource-result','run\\storage')){if(Test-Path ($r+'\\'+$name+'.json')){$result[$name]=Get-Content ($r+'\\'+$name+'.json') -Raw|ConvertFrom-Json}};$result|ConvertTo-Json -Depth 8"
    win = json.loads(ps(code, 'windows-status').decode('utf-8-sig'))
    code = f'''
import pathlib,json
root=pathlib.Path({p['macRoot']!r});result={{}}
for name in ['worker-result','run/resource-started','run/resource-result','run/storage']:
 path=root/(name+'.json')
 if path.exists():result[name]=json.loads(path.read_text())
print(json.dumps(result))
'''
    value = {'windows': win, 'macos': json.loads(mac(code, 'macos-status'))}
    save('status-' + str(time.time_ns()), value)
    print(json.dumps(value))


def fetch_native():
    p = profile()
    for platform, root in [('windows', p['windowsRoot']), ('macos', p['macRoot'])]:
        for remote, local in [('native', 'native'), ('native-latest', 'latest')]:
            if platform == 'windows':
                data = ps("[Convert]::ToBase64String([IO.File]::ReadAllBytes('" + root + "\\run\\" + remote + ".json'))", 'windows-fetch-' + remote)
                data = base64.b64decode(data.strip())
            else:
                data = mac(f"import pathlib,sys;sys.stdout.buffer.write(pathlib.Path({(root+'/run/'+remote+'.json')!r}).read_bytes())", 'macos-fetch-' + remote)
            value = json.loads(data)
            if value['platform'] != platform or len(data) > 1024*1024: raise ValueError('Invalid native envelope')
            target = WORK / (platform + '-' + local + '.json')
            if target.exists(): raise ValueError('Existing evidence refused')
            target.write_bytes(data)
    print('Four native snapshots saved privately; no device facts printed.')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'start-windows', 'start-macos', 'status', 'fetch-native'])
    parser.add_argument('--work', type=Path, default=WORK)
    args = parser.parse_args()
    WORK = args.work.resolve()
    if not WORK.is_relative_to(ROOT / '.dev/platform-six-20261023'): raise ValueError('Owned workspace required')
    mode = args.mode
    {'prepare': prepare, 'start-windows': start_windows, 'start-macos': start_macos, 'status': status,
     'fetch-native': fetch_native}[mode]()
