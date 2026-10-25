"""Prepare frozen read-only collectors and manage exactly one temporary Windows LocalSystem task."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SSH = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=15']
DOTNET = str(Path.home() / '.dotnet/dotnet')


def save(work, name, value):
    with (work / (name + '.json')).open('x') as f: json.dump(value, f, indent=2)


def command(work, args, name, timeout=180):
    p = subprocess.run(args, capture_output=True, timeout=timeout)
    stem = name + '-' + str(time.time_ns())
    (work / (stem + '.stdout.private')).write_bytes(p.stdout)
    (work / (stem + '.stderr.private')).write_bytes(p.stderr)
    if p.returncode: raise ValueError('Failed phase: ' + name)
    return p.stdout


def ps(work, code, name):
    encoded = base64.b64encode(("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + code).encode('utf-16le')).decode()
    data = command(work, ['ssh', *SSH, 'windows-tailscale',
                   'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + encoded], name)
    return data.decode('utf-8-sig').strip()


def profile(work):
    p = json.loads((work / 'profile.json').read_text())
    if not re.fullmatch('[0-9a-f]{32}', p['identifier']) or p['windowsRoot'] != 'C:\\ProgramData\\SikkerheitLabAccess\\pipeline-tailscale-' + p['identifier']:
        raise ValueError('Invalid owned profile')
    return p


def freeze(work):
    source = work / 'source'; source.mkdir(mode=0o700)
    folders = ['src/Agent/Sikkerheit.Agent', 'src/Agent/Sikkerheit.Agent.Collectors', 'src/Sikkerheit.Contracts',
               'development-package/specs', 'tools/platform-lab/NativeProbe']
    for folder in folders:
        shutil.copytree(ROOT / folder, source / folder, ignore=shutil.ignore_patterns('bin', 'obj', '.DS_Store'))
    for name in ['Directory.Build.props', 'Directory.Packages.props', 'global.json']:
        shutil.copyfile(ROOT / name, source / name)
    (source / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    for src, name in [('tools/windows-lab/TailscaleBaseline.ps1', 'Baseline.ps1'),
                      ('tools/platform-lab/Run-NewCollectors.ps1', 'Run-NewCollectors.ps1'),
                      ('tools/platform-lab/mac_root_collect.py', 'mac_root_collect.py')]:
        shutil.copyfile(ROOT / src, work / name)
    ident = uuid.uuid4().hex
    save(work, 'profile', {'identifier': ident, 'localOwnerUid': os.getuid(), 'windowsAlias': 'windows-tailscale',
         'windowsRoot': 'C:\\ProgramData\\SikkerheitLabAccess\\pipeline-tailscale-' + ident,
         'macExecution': 'local_root', 'newCollectorsOnly': True, 'keyStoreUsed': False,
         'serviceInstalled': False, 'osSettingsChanges': False, 'externalPackageSources': False})
    save(work, 'source-manifest', {'files': {p.relative_to(source).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
         for p in source.rglob('*') if p.is_file()}, 'helpers': {name: hashlib.sha256((work / name).read_bytes()).hexdigest()
         for name in ['Baseline.ps1', 'Run-NewCollectors.ps1', 'mac_root_collect.py']}})
    print('Frozen collectors and root helpers prepared; no target settings changed.')


def build(work):
    source = work / 'source'
    for platform, rid in [('windows', 'win-x64'), ('macos', 'osx-arm64')]:
        target = work / ('payload-' + rid)
        if target.exists(): raise ValueError('New payload directory required')
        command(work, [DOTNET, 'publish', str(source / 'tools/platform-lab/NativeProbe/NativeProbe.csproj'),
            '-c', 'Release', '-r', rid, '--self-contained', 'false', '-p:UseAppHost=true',
            '-p:RuntimeIdentifiers=' + rid, '-p:NuGetLockFilePath=obj/privileged.lock.json', '-p:NuGetAudit=false',
            '--configfile', str(source / 'NuGet.Config'), '--disable-build-servers', '-p:UseSharedCompilation=false',
            '-m:1', '-o', str(target), '-v:q', '--nologo'], 'build-' + rid, timeout=300)
        if any(p.is_symlink() for p in target.rglob('*')): raise ValueError('Payload symlink refused')
        files = {p.relative_to(target).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in target.rglob('*') if p.is_file()}
        save(work, platform + '-manifest', {'rid': rid, 'files': files})
    with zipfile.ZipFile(work / 'windows.zip', 'x', zipfile.ZIP_DEFLATED) as z:
        for name in json.loads((work / 'windows-manifest.json').read_text())['files']:
            z.write(work / 'payload-win-x64' / name, name)
    print('Both native payloads built from frozen source using the existing package cache.')


def start(work):
    p = profile(work); root = p['windowsRoot']; task = 'Sikkerheit-Tailscale-Lab-' + p['identifier']
    created = ps(work, "$r='" + root + "';if(Test-Path $r){throw 'New root required'};"
        "$new=-not(Test-Path (Split-Path $r));New-Item -ItemType Directory -Path $r|Out-Null;"
        "icacls $r /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;"
        "if($LASTEXITCODE){throw 'ACL failed'};@{parentCreated=$new}|ConvertTo-Json", 'windows-create')
    save(work, 'windows-created', json.loads(created))
    for name in ['windows.zip', 'windows-manifest.json', 'profile.json', 'Run-NewCollectors.ps1', 'Baseline.ps1']:
        command(work, ['scp', *SSH, str(work / name), 'windows-tailscale:' + root.replace('\\', '/') + '/' + name], 'upload-' + name)
    expected = {name: hashlib.sha256((work / name).read_bytes()).hexdigest()
                for name in ['windows.zip', 'windows-manifest.json', 'profile.json', 'Run-NewCollectors.ps1', 'Baseline.ps1']}
    verify = "$r='" + root + "';"
    for name, digest in expected.items():
        verify += "if((Get-FileHash ($r+'\\" + name + "')).Hash.ToLowerInvariant() -ne '" + digest + "'){throw 'Upload checksum mismatch'};"
    verify += "Add-Type -AssemblyName System.IO.Compression.FileSystem;[IO.Compression.ZipFile]::ExtractToDirectory(($r+'\\windows.zip'),($r+'\\payload'));"
    verify += "$name='" + task + "';if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'Existing task refused'};"
    verify += "$a=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe') -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+$r+'\\Run-NewCollectors.ps1 -LabRoot '+$r) -WorkingDirectory $r;"
    verify += "$s=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries;"
    verify += "Register-ScheduledTask -TaskName $name -Action $a -Settings $s -User SYSTEM -RunLevel Highest|Out-Null;Start-ScheduledTask -TaskName $name;@{started=$true}|ConvertTo-Json"
    ps(work, verify, 'windows-start')
    save(work, 'windows-started', {'task': task, 'root': root})
    print('Own LocalSystem task started: WIN-024 only, no keys or service installation.')


def status(work):
    p = profile(work); root = p['windowsRoot']; task = 'Sikkerheit-Tailscale-Lab-' + p['identifier']
    data = ps(work, "$r='" + root + "';$t=Get-ScheduledTask -TaskName '" + task + "' -ErrorAction SilentlyContinue;"
        "$v=@{taskState=if($t){[string]$t.State}else{'absent'};hasResult=Test-Path ($r+'\\result.json')};"
        "if($v.hasResult){$v.result=Get-Content ($r+'\\result.json') -Raw|ConvertFrom-Json};$v|ConvertTo-Json -Depth 5", 'windows-status')
    print(data)


def fetch(work):
    p = profile(work); root = p['windowsRoot']; task = 'Sikkerheit-Tailscale-Lab-' + p['identifier']
    code = "$r='" + root + "';$o=Get-Content ($r+'\\profile.json') -Raw|ConvertFrom-Json;if($o.identifier -ne '" + p['identifier'] + "'){throw 'Owner mismatch'};"
    code += "$t=Get-ScheduledTask -TaskName '" + task + "' -ErrorAction SilentlyContinue;if($t -and $t.State -eq 'Running'){throw 'Still running'};"
    code += "if(-not(Test-Path ($r+'\\result.json'))){throw 'Result missing'};"
    code += "if($t){Unregister-ScheduledTask -TaskName '" + task + "' -Confirm:$false};"
    code += "$files=@{};Get-ChildItem -LiteralPath $r -Recurse -File|Where-Object {$_.FullName -notlike ($r+'\\payload\\*') -and $_.Extension -notin @('.zip','.ps1')}|ForEach-Object {"
    code += "if($_.Length -gt 8MB){throw 'Evidence size limit'};$files[$_.FullName.Substring($r.Length+1)]=[Convert]::ToBase64String([IO.File]::ReadAllBytes($_.FullName))};$files|ConvertTo-Json -Compress"
    encoded = json.loads(ps(work, code, 'windows-fetch'))
    target = work / 'windows-evidence'; target.mkdir(mode=0o700)
    for name, data in encoded.items():
        path = Path(name.replace('\\', '/'))
        if path.is_absolute() or '..' in path.parts: raise ValueError('Unsafe evidence path')
        destination = target / path; destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as f: f.write(base64.b64decode(data, validate=True))
    save(work, 'windows-evidence-receipt', {'tasksRemoved': True, 'files': {p.relative_to(target).as_posix():
         hashlib.sha256(p.read_bytes()).hexdigest() for p in target.rglob('*') if p.is_file()}})
    result = json.loads((target / 'result.json').read_text(encoding='utf-8-sig'))
    print(json.dumps({'evidencePreserved': True, 'result': result}))


def cleanup(work):
    p = profile(work); root = p['windowsRoot']; ident = p['identifier']
    if not (work / 'windows-evidence-receipt.json').is_file(): raise ValueError('Preserve evidence first')
    code = "$r='" + root + "';$o=Get-Content ($r+'\\profile.json') -Raw|ConvertFrom-Json;if($o.identifier -ne '" + ident + "'){throw 'Owner mismatch'};"
    code += "if(Get-ScheduledTask -TaskName 'Sikkerheit-Tailscale-Lab-" + ident + "' -ErrorAction SilentlyContinue){throw 'Own task remains'};"
    code += "$p=@(Get-CimInstance Win32_Process|Where-Object {$_.CommandLine -and $_.CommandLine.Contains($r) -and $_.Name -in @('dotnet.exe','Sikkerheit.NativeProbe.exe')});if($p.Count){throw 'Own process remains'};"
    code += "Remove-Item -LiteralPath $r -Recurse -Force;@{directoryRemoved=(-not(Test-Path $r));tasksRemaining=0;ownedProcessesRemaining=0}|ConvertTo-Json"
    result = json.loads(ps(work, code, 'windows-cleanup')); save(work, 'windows-cleanup', result); print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077); parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['freeze', 'build', 'start', 'status', 'fetch', 'cleanup'])
    parser.add_argument('--work', type=Path, required=True); args = parser.parse_args()
    work = args.work.resolve(strict=True)
    if not work.is_relative_to(ROOT / '.dev') or work.is_symlink(): raise ValueError('Private local work directory required')
    {'freeze': freeze, 'build': build, 'start': start, 'status': status, 'fetch': fetch, 'cleanup': cleanup}[args.mode](work)
