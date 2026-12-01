"""Bounded Windows-only security qualification; never reboots or touches a VPS."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import zipfile

from windows_remote import WindowsRemote, HOST, OPTIONS
from windows_vps_lab import profile
from windows_security_proof import verify

ROOT = Path(__file__).resolve().parents[2]


def freeze(work):
    p = profile(work); remote = WindowsRemote(work); root = p['windowsRoot']
    code = "$r='" + root + "';if((Get-Content ($r+'\\owner.txt') -Raw).Trim() -ne '" + p['identifier'] + "'){throw 'Owner mismatch'};"
    code += "if(Test-Path ($r+'\\before.json')){throw 'Started inputs immutable'};if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Agent installed'};"
    code += "$live=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith(($r+'\\probe\\'),[StringComparison]::OrdinalIgnoreCase)});if($live.Count){throw 'Probe live'}"
    remote.ps(code, 'freeze-security-preflight')
    manifest = json.loads((work / 'package/manifest.json').read_text())
    inputs = [(source, 'probe/' + source.name) for source in (work / 'probe').iterdir() if source.is_file()]
    inputs += [(ROOT / 'tools/windows-lab' / name, name) for name in ['Run-SecurityQualification.ps1', 'SecurityQualification.Common.ps1']]
    changes = {}
    for source, name in inputs:
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if manifest['files'].get(name) == digest: continue
        changes[name] = {'before': manifest['files'].get(name), 'after': digest}
        shutil.copyfile(source, work / 'package' / name)
        remote.command(['scp', *OPTIONS, str(source), HOST + ':' + root.replace('\\', '/') + '/' + name], 'freeze-' + source.name)
        manifest['files'][name] = digest
    target = work / 'package/manifest.json'; target.write_text(json.dumps(manifest, indent=2) + '\n')
    remote.upload(target, root.replace('\\', '/') + '/manifest.json', 'freeze-security-manifest')
    (work / 'final-input-freeze.json').write_text(json.dumps({'changes': changes, 'files': len(manifest['files']), 'msiUnchanged': p['msiSha256']}, indent=2) + '\n')
    print(json.dumps({'frozen': True, 'files': len(manifest['files']), 'changed': len(changes), 'installed': False}))


def start(work):
    p = profile(work)
    if not (work / 'execution-approval.json').exists(): raise ValueError('Explicit temporary-lab approval required')
    code = r'''$r='__ROOT__';$name='Sikkerheit-Windows-Security-__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Test-Path ($r+'\before.json')){throw 'Fresh attempt required'}
if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'Existing task refused'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Existing agent refused'}
. ($r+'\TailscaleBaseline.ps1');. ($r+'\SecurityQualification.Common.ps1')
Get-SecurityBaseline|ConvertTo-Json -Depth 40|Set-Content ($r+'\before.json') -Encoding UTF8
$p=Get-Content ($r+'\profile.json') -Raw|ConvertFrom-Json
if($p.operatorSid -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value){throw 'Existing SSH user mismatch'}
$p|Add-Member NoteProperty adminSourcePid $PID -Force
$p|Add-Member NoteProperty startedAt ([DateTime]::UtcNow.ToString('o')) -Force
$p|ConvertTo-Json -Depth 10|Set-Content ($r+'\profile.json') -Encoding UTF8
$args='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$r+'\Run-SecurityQualification.ps1" -LabRoot "'+$r+'"'
$action=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\System32\WindowsPowerShell\v1.0\powershell.exe') -Argument $args
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 35) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
try {
 [void](Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest)
 Start-ScheduledTask $name;$until=(Get-Date).AddMinutes(29)
 # This original approved SSH process stays alive as the token source. No password or new user.
 do{Start-Sleep -Seconds 2;$t=Get-ScheduledTask $name;$info=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $until){throw 'Main task deadline'}}while($t.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
 @{exitCode=$info.LastTaskResult;task=$name;tokenSourcePid=$PID}|ConvertTo-Json|Set-Content ($r+'\task-result.json') -Encoding UTF8
 Get-Content ($r+'\result.json') -Raw
}finally{if((Get-ScheduledTask $name -ErrorAction SilentlyContinue).State -ne 'Running'){Unregister-ScheduledTask $name -Confirm:$false}}
Get-SecurityBaseline|ConvertTo-Json -Depth 40|Set-Content ($r+'\after.json') -Encoding UTF8
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    result = json.loads(WindowsRemote(work).ps(code, 'main-security-controller', timeout=1800))
    (work / 'native-result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'passed': result['passed'], 'checks': len(result['checks']), 'failure': result.get('failure'), 'cleanupError': result['cleanupError']}))


def status(work):
    p = profile(work)
    code = "$r='" + p['windowsRoot'] + "';if(Test-Path ($r+'\\checkpoint.json')){Get-Content ($r+'\\checkpoint.json') -Raw}else{'{\"phase\":\"waiting\"}'}"
    result = json.loads(WindowsRemote(work).ps(code, 'security-status'))
    (work / 'checkpoint.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'phase': result['phase'], 'at': result.get('at')}))


def postflight(work):
    p = profile(work)
    code = r'''$r='__ROOT__';$name='Sikkerheit-Windows-Security-Postflight-__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-ScheduledTask $name -ErrorAction SilentlyContinue){throw 'Existing task refused'}
$a=New-ScheduledTaskAction -Execute ($r+'\probe\Sikkerheit.WindowsSecurityProbe.exe') -Argument ('postflight "'+$r+'"')
try {
 [void](Register-ScheduledTask -TaskName $name -Action $a -User SYSTEM -RunLevel Highest)
 Start-ScheduledTask $name;$until=(Get-Date).AddSeconds(60)
 do{Start-Sleep -Milliseconds 500;$task=Get-ScheduledTask $name;$info=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $until){throw 'Independent postflight timeout'}}while($task.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
 if($info.LastTaskResult -ne 0){throw 'Independent postflight failed'}
 Get-Content ($r+'\independent-postflight.json') -Raw
}finally{Unregister-ScheduledTask $name -Confirm:$false}
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    value = json.loads(WindowsRemote(work).ps(code, 'independent-security-postflight', timeout=90))
    (work / 'independent-postflight.json').write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps(value))


def fetch(work):
    p = profile(work); remote = WindowsRemote(work)
    code = r'''$r='__ROOT__';if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-ScheduledTask ('Sikkerheit-Windows-Security-__ID__') -ErrorAction SilentlyContinue){throw 'Main task remains'}
. ($r+'\TailscaleBaseline.ps1');. ($r+'\SecurityQualification.Common.ps1')
Get-SecurityBaseline|ConvertTo-Json -Depth 40|Set-Content ($r+'\after.json') -Encoding UTF8
$profile=Get-Content ($r+'\profile.json') -Raw|ConvertFrom-Json
$events=@(Get-WinEvent -FilterHashtable @{LogName='Application';StartTime=([datetime]$profile.startedAt)} -MaxEvents 100001 -ErrorAction SilentlyContinue)
if($events.Count -gt 100000){throw 'Bounded SID audit limit'}
$own=@($events|Where-Object {$_.ProviderName -in @('Sikkerheit.Agent',('Sikkerheit.NativeComLab.'+$profile.identifier))})
$hits=@($own|Where-Object {$_.ToXml().Contains($profile.operatorSid)}|ForEach-Object {@{recordId=$_.RecordId;eventId=$_.Id;provider=$_.ProviderName}})
@{passed=($own.Count -gt 0 -and $hits.Count -eq 0);recordsReviewed=$own.Count;findings=$hits;scope='Existing Brukar SID in own Application providers only; Security legitimately contains caller SID'}|ConvertTo-Json -Depth 6|Set-Content ($r+'\operator-sid-audit.json') -Encoding UTF8
$files=@(Get-ChildItem $r -File|Where-Object {$_.Extension -in @('.json','.log') -and $_.Name -ne 'audit-canaries.private.json'})
Add-Type -AssemblyName System.IO.Compression;Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=$r+'\security-evidence-'+[Guid]::NewGuid().ToString('N')+'.zip';$hashes=[ordered]@{}
$archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
try{foreach($file in $files){if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked evidence refused'};$hashes[$file.Name]=(Get-FileHash $file.FullName).Hash.ToLowerInvariant();[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$file.FullName,$file.Name,[IO.Compression.CompressionLevel]::Optimal)}}finally{$archive.Dispose()}
@{name=[IO.Path]::GetFileName($zip);sha256=(Get-FileHash $zip).Hash.ToLowerInvariant();files=$hashes}|ConvertTo-Json -Depth 6 -Compress
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    receipt = json.loads(remote.ps(code, 'security-package-evidence'))
    name = receipt['name']
    if '/' in name or '\\' in name or not name.startswith('security-evidence-') or not name.endswith('.zip'): raise ValueError('Unsafe archive name')
    target = work / name
    remote.command(['scp', *OPTIONS, HOST + ':' + p['windowsRoot'].replace('\\', '/') + '/' + name, str(target)], 'security-evidence-download')
    if hashlib.sha256(target.read_bytes()).hexdigest() != receipt['sha256']: raise ValueError('Archive SHA mismatch')
    out = work / name[:-4]; out.mkdir(mode=0o700)
    with zipfile.ZipFile(target) as archive:
        if sum(f.file_size for f in archive.infolist()) > 64*1024**2: raise ValueError('Oversized evidence')
        for entry in archive.infolist():
            if len(Path(entry.filename).parts) != 1 or entry.filename not in receipt['files']: raise ValueError('Unsafe archive member')
            data = archive.read(entry)
            if hashlib.sha256(data).hexdigest() != receipt['files'][entry.filename]: raise ValueError('File SHA mismatch')
            (out / entry.filename).write_bytes(data)
    read = lambda name: json.loads((out / name).read_text(encoding='utf-8-sig'))
    before, after, result = read('before.json'), read('after.json'), read('result.json')
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    passed = result['passed'] and not result['cleanupError'] and not result['keyCleanupFallbackUsed'] and not changed and read('task-result.json')['exitCode'] == 0 and read('operator-sid-audit.json')['passed']
    proof = None
    if passed:
        worker_sha = hashlib.sha256((work / 'package/payload/Sikkerheit.Agent.dll').read_bytes()).hexdigest()
        proof = verify(read('user-result.private.json'), read('restricted-launch.json'), read('log-audit.json'),
            read('fault-exit.json'), read('fault-process-exit.json'), read('fault-recovered.json'), read('fault-scm.json'),
            read('com-entered-1.json'), [read('wmi-entered-2.json'), read('wmi-entered-3.json')], worker_sha, p['operatorSid'])
    review = {'passed': passed, 'baselineChanged': changed, 'result': result, 'nativeProof': proof, 'evidenceDirectory': out.name, 'archiveSha256': receipt['sha256']}
    (work / 'evidence-review.json').write_text(json.dumps(review, indent=2) + '\n')
    (work / 'return-manifest.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps({'passed': passed, 'checks': len(result['checks']), 'baselineChanged': changed, 'cleanupError': result['cleanupError']}))


def cleanup(work):
    p = profile(work); review = json.loads((work / 'evidence-review.json').read_text())
    result = review['result']
    post = json.loads((work / 'independent-postflight.json').read_text())
    cleaned = not review['baselineChanged'] and all(result.get(key) is True for key in
        ['ownInstallationRemoved', 'defaultKeysAbsent', 'ownFaultServiceRemoved', 'serveRestored'])
    if not cleaned or not post['passed'] or not post['auditAndSourcesRestored']:
        raise ValueError('Independent cleanup and unchanged baseline required, including failed attempts')
    code = r'''$r='__ROOT__';if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Agent present'}
if(Get-Service ('Sikkerheit.NativeComLab.__ID__') -ErrorAction SilentlyContinue){throw 'Own fault service present'}
$live=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith(($r+'\'),[StringComparison]::OrdinalIgnoreCase)});if($live.Count){throw 'Owned process remains'}
if(Test-Path ($r+'\audit-canaries.private.json')){throw 'Canaries remain'}
$links=@(Get-ChildItem $r -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint});if($links.Count){throw 'Linked root refused'}
Remove-Item -LiteralPath $r -Recurse -Force
@{rootRemoved=(-not(Test-Path -LiteralPath $r));ownProcessesRemoved=$true;tasksRemoved=$true;rebootPerformed=$false}|ConvertTo-Json -Compress
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    value = json.loads(WindowsRemote(work).ps(code, 'security-owned-root-cleanup'))
    (work / 'cleanup.json').write_text(json.dumps(value, indent=2) + '\n'); print(json.dumps(value))


def com_preflight(work, mode='com-preflight', receipt='com-preflight'):
    p = profile(work)
    code = r'''$r='__ROOT__';$name='Sikkerheit-Windows-Security-Preflight-__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'Existing task refused'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Installed agent refused'}
$action=New-ScheduledTaskAction -Execute ($r+'\probe\Sikkerheit.WindowsSecurityProbe.exe') -Argument ('__MODE__ "'+$r+'"')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
try {
 [void](Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest)
 Start-ScheduledTask $name;$until=(Get-Date).AddSeconds(100)
 do{Start-Sleep -Milliseconds 500;$task=Get-ScheduledTask $name;$info=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $until){throw 'COM preflight deadline'}}while($task.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
 if($info.LastTaskResult -ne 0){throw ('COM preflight failed: '+$info.LastTaskResult)}
 Get-Content ($r+'\__RECEIPT__.json') -Raw
}finally{if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){Unregister-ScheduledTask $name -Confirm:$false}}
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier']).replace('__MODE__', mode).replace('__RECEIPT__', receipt)
    result = json.loads(WindowsRemote(work).ps(code, 'native-' + mode, timeout=130))
    (work / ('native-' + mode + '.json')).write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


def token_preflight(work):
    p = profile(work)
    code = r'''$r='__ROOT__';$name='Sikkerheit-Windows-Token-Control-__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Installed agent refused'}
$p=Get-Content ($r+'\profile.json') -Raw|ConvertFrom-Json
if($p.operatorSid -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value){throw 'Source user mismatch'}
@{identifier=$p.identifier;operatorSid=$p.operatorSid;tokenControlOnly=$true}|ConvertTo-Json|Set-Content ($r+'\probe\token-config.json') -Encoding UTF8
& icacls.exe ($r+'\probe') /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q|Out-Null
if($LASTEXITCODE -ne 0){throw 'Public fixture RX failed'}
if(Get-ScheduledTask $name -ErrorAction SilentlyContinue){throw 'Existing control task refused'}
$a=New-ScheduledTaskAction -Execute ($r+'\probe\Sikkerheit.WindowsSecurityProbe.exe') -Argument ('restricted-control "'+$r+'" '+$PID)
try{
 [void](Register-ScheduledTask -TaskName $name -Action $a -User SYSTEM -RunLevel Highest)
 Start-ScheduledTask $name;$until=(Get-Date).AddSeconds(70)
 do{Start-Sleep -Milliseconds 500;$t=Get-ScheduledTask $name;$info=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $until){throw 'Token control deadline'}}while($t.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
 @{taskExit=$info.LastTaskResult;launch=([IO.File]::ReadAllText($r+'\token-launch.json')|ConvertFrom-Json);child=([IO.File]::ReadAllText($r+'\token-control.private.json')|ConvertFrom-Json)}|ConvertTo-Json -Depth 8 -Compress
}finally{if((Get-ScheduledTask $name -ErrorAction SilentlyContinue).State -ne 'Running'){Unregister-ScheduledTask $name -Confirm:$false}}
'''.replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    value = json.loads(WindowsRemote(work).ps(code, 'token-only-preflight', timeout=90))
    (work / 'token-only-preflight.json').write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['com-preflight', 'exit-preflight', 'token-preflight', 'freeze', 'start', 'status', 'postflight', 'fetch', 'cleanup'])
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    {'com-preflight': com_preflight, 'exit-preflight': lambda w: com_preflight(w, 'wait-exit-control', 'exit-code-control'),
        'token-preflight': token_preflight, 'freeze': freeze, 'start': start, 'status': status,
        'postflight': postflight, 'fetch': fetch, 'cleanup': cleanup}[args.mode](WindowsRemote(args.work).work)
