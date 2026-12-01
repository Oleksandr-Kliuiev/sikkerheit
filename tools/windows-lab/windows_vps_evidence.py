"""Fetch SHA-checked SYSTEM evidence; remove only the clean owned Windows lab root."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import zipfile

from windows_remote import HOST, OPTIONS, WindowsRemote
from windows_vps_lab import profile


def fetch(work):
    p = profile(work)
    remote = WindowsRemote(work)
    code = r"""$r='__ROOT__';$name='Sikkerheit-Windows-Vps-__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
$task=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
if($task){
 if($task.State -eq 'Running'){throw 'Worker still running'}
 $expected='-NoProfile -ExecutionPolicy Bypass -File "'+$r+'\worker.ps1"'
 if($task.Actions.Arguments -cne $expected){throw 'Unexpected task action'}
 $info=Get-ScheduledTaskInfo -TaskName $name
 @{exitCode=$info.LastTaskResult;task=$name}|ConvertTo-Json|Set-Content ($r+'\task-result.json') -Encoding UTF8
 Unregister-ScheduledTask -TaskName $name -Confirm:$false
}
. ($r+'\TailscaleBaseline.ps1');Get-TailscaleLabBaseline|ConvertTo-Json -Depth 35|Set-Content ($r+'\after.json') -Encoding UTF8
$names=@('owner.txt','manifest.json','profile.json','before.json','after.json','result.json','task-result.json',
 'checkpoint.json','first.json','scm.json','second.json','revoked.json','install.log','uninstall.log','worker.private.log','system-preflight.json',
 'queue.json','upgraded.json','lost.json','drained.json','upgrade.log','upgrade-proof.json')
$files=@($names|ForEach-Object {$path=Join-Path $r $_;if(Test-Path -LiteralPath $path){Get-Item -LiteralPath $path}})
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=Join-Path $r ('evidence-'+[Guid]::NewGuid().ToString('N')+'.zip')
$archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
$hashes=[ordered]@{}
try{foreach($f in $files){if($f.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked evidence refused'};$hashes[$f.Name]=(Get-FileHash $f.FullName).Hash.ToLowerInvariant();[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$f.FullName,$f.Name,[IO.Compression.CompressionLevel]::Optimal)}}finally{$archive.Dispose()}
@{archiveName=[IO.Path]::GetFileName($zip);archiveSha256=(Get-FileHash $zip).Hash.ToLowerInvariant();files=$hashes}|ConvertTo-Json -Depth 6 -Compress
""".replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    manifest = json.loads(remote.ps(code, 'evidence-package'))
    name = manifest['archiveName']
    if not name.startswith('evidence-') or '/' in name or '\\' in name or not name.endswith('.zip'):
        raise ValueError('Unexpected evidence archive')
    target = work / name
    remote.command(['scp', *OPTIONS, HOST + ':' + p['windowsRoot'].replace('\\', '/') + '/' + name,
        str(target)], 'evidence-download')
    if hashlib.sha256(target.read_bytes()).hexdigest() != manifest['archiveSha256']:
        raise ValueError('Evidence archive SHA mismatch')
    out = work / ('evidence-' + name[9:-4])
    out.mkdir(mode=0o700)
    with zipfile.ZipFile(target) as archive:
        if sum(f.file_size for f in archive.infolist()) > 64 * 1024**2:
            raise ValueError('Oversized evidence')
        for entry in archive.infolist():
            if entry.is_dir() or len(Path(entry.filename).parts) != 1 or entry.filename not in manifest['files']:
                raise ValueError('Unsafe evidence entry')
            data = archive.read(entry)
            if hashlib.sha256(data).hexdigest() != manifest['files'][entry.filename]:
                raise ValueError('Evidence file SHA mismatch')
            (out / entry.filename).write_bytes(data)
    before = json.loads((out / 'before.json').read_text(encoding='utf-8-sig'))
    after = json.loads((out / 'after.json').read_text(encoding='utf-8-sig'))
    changed = [k for k in set(before) | set(after) if before.get(k) != after.get(k)]
    result = json.loads((out / 'result.json').read_text(encoding='utf-8-sig'))
    task = json.loads((out / 'task-result.json').read_text(encoding='utf-8-sig'))
    passed = result['passed'] and result['ownInstallationRemoved'] and result['deviceKeysAbsent'] and not result['cleanupError']
    review = {'passed': bool(passed and not changed and task['exitCode'] == 0), 'baselineChanged': changed,
        'result': result, 'taskExitCode': task['exitCode'], 'archiveSha256': manifest['archiveSha256'],
        'evidenceDirectory': out.name}
    (work / 'windows-evidence-review.json').write_text(json.dumps(review, indent=2) + '\n')
    (work / 'windows-return-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps({'passed': review['passed'], 'checks': len(result['checks']), 'baselineChanged': changed,
        'cleanupError': result['cleanupError'], 'evidenceDirectory': out.name}))


def cleanup(work):
    p = profile(work)
    review = json.loads((work / 'windows-evidence-review.json').read_text())
    if not review['passed'] or review['baselineChanged'] or review['result']['keyCleanupFallbackUsed']:
        raise ValueError('Successful native/API cleanup and unchanged baseline required')
    remote = WindowsRemote(work)
    code = r"""$r='__ROOT__';$id='__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne $id){throw 'Owner mismatch'}
if((Get-Item -LiteralPath $r).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked root refused'}
if(Get-ScheduledTask -TaskName ('Sikkerheit-Windows-Vps-'+$id) -ErrorAction SilentlyContinue){throw 'Worker task remains'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Agent remains'}
$result=Get-Content ($r+'\result.json') -Raw|ConvertFrom-Json
if(-not $result.passed -or -not $result.ownInstallationRemoved -or -not $result.deviceKeysAbsent -or $result.cleanupError){throw 'Cleanup proof incomplete'}
$processes=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith(($r+'\'),[StringComparison]::OrdinalIgnoreCase)})
if($processes.Count){throw 'Owned payload remains active'}
. ($r+'\TailscaleBaseline.ps1');Get-TailscaleLabBaseline|ConvertTo-Json -Depth 35 -Compress
""".replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    current = json.loads(remote.ps(code, 'cleanup-baseline'))
    before = json.loads((work / review['evidenceDirectory'] / 'before.json').read_text(encoding='utf-8-sig'))
    if current != before:
        raise ValueError('Postflight baseline changed; owned evidence retained')
    code = r"""$r='__ROOT__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
Remove-Item -LiteralPath $r -Recurse -Force
@{rootRemoved=(-not(Test-Path -LiteralPath $r));tasksRemoved=$true;baselineChanged=@()}|ConvertTo-Json -Compress
""".replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    value = json.loads(remote.ps(code, 'cleanup-owned-root'))
    if not value['rootRemoved']:
        raise ValueError('Owned root removal failed')
    (work / 'enrollment-secret.json').unlink(missing_ok=True)
    (work / 'windows-cleanup.json').write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['fetch', 'cleanup'])
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = WindowsRemote(args.work).work
    {'fetch': fetch, 'cleanup': cleanup}[args.mode](work)
