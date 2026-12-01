"""Run the owned standard-user logon lab without reboot, external ingress or plaintext credential files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import zipfile

from windows_remote import WindowsRemote, HOST, OPTIONS
from windows_vps_lab import profile
from windows_standalone_proof import verify


def start(work):
    p = profile(work)
    if not json.loads((work / 'execution-approval.json').read_text())['approved']: raise ValueError('Explicit lab approval required')
    code = r'''$r='__ROOT__';$name='Sikkerheit-UserSession-System-__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__' -or (Test-Path ($r+'\before.json'))){throw 'Fresh owned root required'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Existing installation refused'}
. ($r+'\TailscaleBaseline.ps1');. ($r+'\SecurityQualification.Common.ps1');. ($r+'\StandaloneUser.Common.ps1')
Get-StandaloneBaseline|ConvertTo-Json -Depth 40|Set-Content ($r+'\before.json') -Encoding UTF8
$identity=(& ($r+'\probe\Sikkerheit.WindowsSecurityProbe.exe') caller-identity $r)|ConvertFrom-Json
if($LASTEXITCODE -ne 0){throw 'Operator identity failed'}
$p=Get-Content ($r+'\profile.json') -Raw|ConvertFrom-Json
if($identity.primarySid -cne $p.operatorSid){throw 'Operator SID changed'}
$p|Add-Member NoteProperty operatorLogonIdHex $identity.logonIdHex -Force
$p|ConvertTo-Json -Depth 10|Set-Content ($r+'\profile.json') -Encoding UTF8
[IO.File]::WriteAllText(($r+'\operator-identity.json'),($identity|ConvertTo-Json -Depth 8))
if(Get-ScheduledTask $name -ErrorAction SilentlyContinue){throw 'Existing system task refused'}
$a=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\System32\WindowsPowerShell\v1.0\powershell.exe') -Argument ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$r+'\Run-StandaloneUser.ps1" -LabRoot "'+$r+'"')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
try{
 [void](Register-ScheduledTask -TaskName $name -Action $a -Settings $settings -User SYSTEM -RunLevel Highest)
 Start-ScheduledTask $name;$until=(Get-Date).AddMinutes(12)
 do{Start-Sleep -Seconds 2;$t=Get-ScheduledTask $name;$i=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $until){throw 'Main deadline'}}while($t.State -eq 'Running' -or $i.LastRunTime.Year -lt 2026)
 @{exitCode=$i.LastTaskResult}|ConvertTo-Json|Set-Content ($r+'\task-result.json') -Encoding UTF8
 Get-Content ($r+'\result.json') -Raw
}finally{if((Get-ScheduledTask $name -ErrorAction SilentlyContinue).State -ne 'Running'){Unregister-ScheduledTask $name -Confirm:$false}}
Get-StandaloneBaseline|ConvertTo-Json -Depth 40|Set-Content ($r+'\after.json') -Encoding UTF8
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    result = json.loads(WindowsRemote(work).ps(code, 'standard-user-controller', timeout=780))
    (work / 'native-result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'passed': result['passed'], 'checks': len(result['checks']), 'failure': result.get('failure'), 'cleanupErrors': result['cleanupErrors']}))


def postflight(work):
    p = profile(work)
    code = r'''$r='__ROOT__';$name='Sikkerheit-UserSession-Postflight-__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-ScheduledTask $name -ErrorAction SilentlyContinue){throw 'Existing task refused'}
$a=New-ScheduledTaskAction -Execute ($r+'\probe\Sikkerheit.WindowsSecurityProbe.exe') -Argument ('standalone-postflight "'+$r+'"')
try{
 [void](Register-ScheduledTask -TaskName $name -Action $a -User SYSTEM -RunLevel Highest)
 Start-ScheduledTask $name;$until=(Get-Date).AddSeconds(60)
 do{Start-Sleep -Milliseconds 500;$t=Get-ScheduledTask $name;$i=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $until){throw 'Postflight deadline'}}while($t.State -eq 'Running' -or $i.LastRunTime.Year -lt 2026)
 if($i.LastTaskResult -ne 0){throw 'Independent cleanup failed'}
 Get-Content ($r+'\independent-postflight.json') -Raw
}finally{Unregister-ScheduledTask $name -Confirm:$false}
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    result = json.loads(WindowsRemote(work).ps(code, 'independent-user-postflight', timeout=90))
    (work / 'independent-postflight.json').write_text(json.dumps(result, indent=2) + '\n'); print(json.dumps(result))


def fetch(work):
    p = profile(work); remote = WindowsRemote(work)
    code = r'''$r='__ROOT__';if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-ScheduledTask ('Sikkerheit-UserSession-System-__ID__') -ErrorAction SilentlyContinue){throw 'Main task remains'}
. ($r+'\TailscaleBaseline.ps1');. ($r+'\SecurityQualification.Common.ps1');. ($r+'\StandaloneUser.Common.ps1')
Get-StandaloneBaseline|ConvertTo-Json -Depth 40|Set-Content ($r+'\after.json') -Encoding UTF8
$files=@(Get-ChildItem $r -File|Where-Object {$_.Extension -in @('.json','.log')})
Add-Type -AssemblyName System.IO.Compression;Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=$r+'\user-session-evidence-'+[Guid]::NewGuid().ToString('N')+'.zip';$hashes=[ordered]@{}
$archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
try{foreach($file in $files){if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked evidence refused'};$hashes[$file.Name]=(Get-FileHash $file.FullName).Hash.ToLowerInvariant();[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$file.FullName,$file.Name,[IO.Compression.CompressionLevel]::Optimal)}}finally{$archive.Dispose()}
@{name=[IO.Path]::GetFileName($zip);sha256=(Get-FileHash $zip).Hash.ToLowerInvariant();files=$hashes}|ConvertTo-Json -Depth 5 -Compress
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    receipt = json.loads(remote.ps(code, 'package-user-evidence')); name = receipt['name']
    if '/' in name or '\\' in name or not name.startswith('user-session-evidence-'): raise ValueError('Unsafe archive')
    target = work / name
    remote.command(['scp', *OPTIONS, HOST + ':' + p['windowsRoot'].replace('\\', '/') + '/' + name, str(target)], 'download-user-evidence')
    if hashlib.sha256(target.read_bytes()).hexdigest() != receipt['sha256']: raise ValueError('Archive hash mismatch')
    out = work / name[:-4]; out.mkdir(mode=0o700)
    with zipfile.ZipFile(target) as archive:
        if sum(f.file_size for f in archive.infolist()) > 64*1024**2: raise ValueError('Oversized evidence')
        for entry in archive.infolist():
            if len(Path(entry.filename).parts) != 1 or entry.filename not in receipt['files']: raise ValueError('Unsafe evidence member')
            data = archive.read(entry)
            if hashlib.sha256(data).hexdigest() != receipt['files'][entry.filename]: raise ValueError('Evidence hash mismatch')
            (out / entry.filename).write_bytes(data)
    read = lambda n: json.loads((out / n).read_text(encoding='utf-8-sig'))
    result = read('result.json'); before, after = read('before.json'), read('after.json')
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    passed = result['passed'] and not result['cleanupErrors'] and not changed and read('task-result.json')['exitCode'] == 0
    proof = None
    if passed:
        operator = read('operator-identity.json')
        proof = verify(read('separate-session-control.json'), read('separate-session-access.json'), read('material-before-user.json'),
            read('material-after-user.json'), read('material-seeded.json'), read('user-task-owned.json'), p['operatorSid'], operator['logonIdHex'])
    value = {'passed': passed, 'baselineChanged': changed, 'nativeProof': proof, 'result': result, 'evidenceDirectory': out.name, 'archiveSha256': receipt['sha256']}
    (work / 'evidence-review.json').write_text(json.dumps(value, indent=2) + '\n')
    (work / 'return-manifest.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps({'passed': passed, 'checks': len(result['checks']), 'baselineChanged': changed, 'nativeProof': proof, 'failure': result.get('failure'), 'cleanupErrors': result['cleanupErrors']}))


def cleanup(work):
    p = profile(work); review = json.loads((work / 'evidence-review.json').read_text())
    if review['baselineChanged'] or not json.loads((work / 'independent-postflight.json').read_text())['passed']:
        raise ValueError('Independent clean baseline required, including failed attempts')
    code = r'''$r='__ROOT__';if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if((Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -or (Get-LocalUser -Name '__USER__' -ErrorAction SilentlyContinue) -or (Test-Path '__PUBLIC__')){throw 'Lab components remain'}
if(@(Get-ScheduledTask|Where-Object {$_.TaskName.Contains('__ID__')}).Count){throw 'Owned tasks remain'}
$live=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith(($r+'\'),[StringComparison]::OrdinalIgnoreCase)});if($live.Count){throw 'Own process remains'}
if(@(Get-ChildItem $r -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'Linked root refused'}
Remove-Item -LiteralPath $r -Recurse -Force
@{rootRemoved=(-not(Test-Path $r));accountAbsent=$true;publicRootAbsent=$true;rebootPerformed=$false}|ConvertTo-Json -Compress
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier']).replace('__USER__', p['testUserName']).replace('__PUBLIC__', p['publicRoot'])
    result = json.loads(WindowsRemote(work).ps(code, 'owned-user-root-cleanup'))
    (work / 'cleanup.json').write_text(json.dumps(result, indent=2) + '\n'); print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('mode', choices=['start', 'postflight', 'fetch', 'cleanup'])
    parser.add_argument('--work', type=Path, required=True); args = parser.parse_args()
    {'start': start, 'postflight': postflight, 'fetch': fetch, 'cleanup': cleanup}[args.mode](WindowsRemote(args.work).work)
