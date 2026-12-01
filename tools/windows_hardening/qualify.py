"""Pinned, read-only Windows x64 reference audit on the already authorized windows-tailscale lab.

Actions are explicit. An observation timeout never restarts work or removes a live task/process.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile
import shutil
import sys
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from catalog import build, InvalidReference, ROOT
from normalize import from_csv

SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=12', 'windows-tailscale']


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def save(work, name, value):
    path = work / name
    with path.open('x') as stream: json.dump(value, stream, ensure_ascii=False, indent=2); stream.write('\n')
    path.chmod(0o600)


def shell(work, phase, code, timeout=30):
    code = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + code
    encoded = base64.b64encode(code.encode('utf-16le')).decode()
    result = subprocess.run([*SSH, 'powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
                            capture_output=True, timeout=timeout)
    identity = phase + '-' + uuid.uuid4().hex[:8]
    for suffix, data in [('stdout', result.stdout), ('stderr', result.stderr)]:
        path = work / (identity + '.' + suffix); path.write_bytes(data); path.chmod(0o600)
    if result.returncode: raise InvalidReference('native_phase_failed_' + phase)
    return json.loads(result.stdout.decode('utf-8-sig').strip())


def prepare(work, source, native_probe=None):
    catalog = build(source)
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    identifier = uuid.uuid4().hex
    profile = {'identifier': identifier, 'windowsRoot': 'C:\\ProgramData\\SikkerheitLabAccess\\hardening-ref-' + identifier,
               'taskName': 'Sikkerheit-Hardening-Ref-' + identifier, 'createdAt': datetime.now(timezone.utc).isoformat(),
               'nativeBuilds': catalog['builds'], 'configurationWritesAllowed': False}
    payload = work / 'payload'; payload.mkdir(mode=0o700)
    if native_probe is not None:
        executable = native_probe / 'Sikkerheit.HardeningReferenceProbe.exe'
        data = executable.read_bytes(); pe = int.from_bytes(data[60:64], 'little')
        if data[:2] != b'MZ' or data[pe:pe+4] != b'PE\x00\x00' or int.from_bytes(data[pe+4:pe+6], 'little') != 0x8664:
            raise InvalidReference('native_x64_probe_required')
        paths = [p for p in native_probe.rglob('*') if p.is_file()]
        if not 1 <= len(paths) <= 512 or sum(p.stat().st_size for p in paths) > 128*1024*1024 \
                or any(p.is_symlink() for p in native_probe.rglob('*')):
            raise InvalidReference('bounded_regular_probe_required')
        shutil.copytree(native_probe, payload / 'probe')
    lock = json.loads((ROOT / 'source-lock.json').read_text())
    for relative in lock['files']:
        target = payload / 'source' / relative; target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(source / relative, target)
    for name in ('Run-ReferenceAudit.ps1', 'source-lock.json'): shutil.copyfile(ROOT / name, payload / name)
    (payload / 'owner.json').write_text(json.dumps(profile, indent=2) + '\n')
    (payload / 'catalog.json').write_text(json.dumps(catalog, indent=2) + '\n')
    files = {str(p.relative_to(payload)).replace('\\', '/'): sha(p) for p in sorted(payload.rglob('*')) if p.is_file()}
    (payload / 'transport.json').write_text(json.dumps({'files': files}, indent=2) + '\n')
    with zipfile.ZipFile(work / 'package.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for p in sorted(payload.rglob('*')):
            if p.is_file(): archive.write(p, p.relative_to(payload))
    profile['archiveSha256'] = sha(work / 'package.zip')
    save(work, 'profile.json', profile)
    print(json.dumps({'prepared': True, 'expectedReferenceRows': len(catalog['entries']), 'installedAgentChanged': False,
                      'nativeProbeIncluded': native_probe is not None}))


def profile(work):
    value = json.loads((work / 'profile.json').read_text())
    fields = {'identifier', 'windowsRoot', 'taskName', 'createdAt', 'nativeBuilds', 'configurationWritesAllowed', 'archiveSha256'}
    if not isinstance(value, dict) or set(value) != fields or not isinstance(value['identifier'], str) \
            or not re.fullmatch('[a-f0-9]{32}', value['identifier']) \
            or value['windowsRoot'] != 'C:\\ProgramData\\SikkerheitLabAccess\\hardening-ref-' + value['identifier'] \
            or value['taskName'] != 'Sikkerheit-Hardening-Ref-' + value['identifier'] \
            or value['configurationWritesAllowed'] is not False or value['nativeBuilds'] != [19045] \
            or not isinstance(value['archiveSha256'], str) or not re.fullmatch('[a-f0-9]{64}', value['archiveSha256']):
        raise InvalidReference('invalid_owned_lab_profile')
    return value


def start(work):
    p = profile(work); root = p['windowsRoot']; task = p['taskName']
    if sha(work / 'package.zip') != p['archiveSha256']: raise InvalidReference('local_package_changed')
    shell(work, 'create', f"""
    $r='{root}';$parent=Split-Path $r
    if(Test-Path -LiteralPath $r){{throw 'existing_reference_root_rejected'}}
    if(-not(Test-Path -LiteralPath $parent) -or ((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint)){{throw 'authorized_lab_parent_required'}}
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){{
        $identity=New-Object Security.Principal.SecurityIdentifier($sid)
        $rule=New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }}
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    [IO.Directory]::CreateDirectory($r,$acl)|Out-Null
    @{{created=$true;root=$r}}|ConvertTo-Json -Compress
    """)
    result = subprocess.run(['scp', *SSH[1:-1], str(work / 'package.zip'), 'windows-tailscale:' + root.replace('\\', '/') + '/package.zip'],
                            capture_output=True, timeout=90)
    if result.returncode: raise InvalidReference('reference_transfer_failed')
    receipt = shell(work, 'start', f"""
    $r='{root}';$task='{task}'
    if((Get-FileHash -LiteralPath ($r+'\\package.zip') -Algorithm SHA256).Hash.ToLowerInvariant() -ne '{p['archiveSha256']}'){{throw 'archive_hash_changed'}}
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory(($r+'\\package.zip'),$r)
    $m=Get-Content ($r+'\\transport.json') -Raw|ConvertFrom-Json
    foreach($f in $m.files.PSObject.Properties){{if((Get-FileHash -LiteralPath ($r+'\\'+$f.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $f.Value){{throw 'source_hash_changed'}}}}
    if(Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue){{throw 'existing_task_rejected'}}
    $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$r+'\\Run-ReferenceAudit.ps1" -LabRoot "'+$r+'"') -WorkingDirectory $r
    $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $task -Action $action -Settings $settings -User SYSTEM -RunLevel Highest|Out-Null
    Start-ScheduledTask -TaskName $task
    @{{started=$true;task=$task;boundedMinutes=10;sourceHashesVerified=$true}}|ConvertTo-Json -Compress
    """)
    save(work, 'started.json', receipt); print(json.dumps(receipt))


def status(work, *, emit=True):
    p = profile(work); root, task = p['windowsRoot'], p['taskName']
    value = shell(work, 'status', f"""
    $r='{root}';$task=Get-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue
    $workers=@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'"|Where-Object {{$_.CommandLine -like ('*'+$r+'\\Run-ReferenceAudit.ps1*')}})
    if($workers.Count -gt 1){{throw 'ambiguous_reference_workers'}}
    $receipt=$null
    if(Test-Path -LiteralPath ($r+'\\receipt.json')){{$receipt=Get-Content ($r+'\\receipt.json') -Raw|ConvertFrom-Json}}
    $info=if($task){{Get-ScheduledTaskInfo -TaskName '{task}'}}else{{$null}}
    @{{workerCount=$workers.Count;taskState=if($task){{[string]$task.State}}else{{$null}};
       lastTaskResult=if($info){{$info.LastTaskResult}}else{{$null}};hasRun=if($info){{$info.LastRunTime.Year -ge 2026}}else{{$false}};
       receipt=$receipt}}|ConvertTo-Json -Depth 8 -Compress
    """)
    if emit: print(json.dumps(value))
    return value


def fetch(work):
    state = status(work, emit=False)
    if state['workerCount'] or state['taskState'] in ('Running', 'Queued') or not state['hasRun']:
        raise InvalidReference('reference_work_is_still_live')
    root = profile(work)['windowsRoot']
    values = shell(work, 'fetch', f"""
    $r='{root}';$files=[ordered]@{{}}
    foreach($name in @('receipt.json','before.json','after.json','reference.csv','upstream.private.log','native-probe.json','native-tests.xml','native-tests.private.log')){{
        $p=Join-Path $r $name
        if(Test-Path -LiteralPath $p){{
            $f=Get-Item -LiteralPath $p
            if($f.Length -gt 1048576 -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){{throw 'reference_output_bounds'}}
            $files[$name]=@{{sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant();base64=[Convert]::ToBase64String([IO.File]::ReadAllBytes($p))}}
        }}
    }}
    $files|ConvertTo-Json -Depth 5 -Compress
    """, timeout=45)
    dest = work / 'native-evidence'; dest.mkdir(mode=0o700, exist_ok=False)
    for name, row in values.items():
        if Path(name).name != name: raise InvalidReference('reference_output_path')
        raw = base64.b64decode(row['base64'], validate=True)
        if hashlib.sha256(raw).hexdigest() != row['sha256']: raise InvalidReference('reference_transfer_hash')
        path = dest / name; path.write_bytes(raw); path.chmod(0o600)
    receipt = json.loads((dest / 'receipt.json').read_text(encoding='utf-8-sig'))
    if not receipt['passed']: raise InvalidReference('reference_native_failed_preserve_evidence')
    if sha(dest / 'reference.csv') != receipt['reportSha256']: raise InvalidReference('reference_receipt_digest')
    catalog = json.loads((work / 'payload/catalog.json').read_text())
    result = from_csv((dest / 'reference.csv').read_bytes(), catalog, receipt['build'])
    save(work, 'normalized-reference.json', result)
    save(work, 'fetched.json', {name: row['sha256'] for name, row in values.items()})
    print(json.dumps({'nativePassed': True, 'expected': result['expected'], 'coverage': result['coverage'], 'assessmentApplied': False}))


def cleanup(work):
    if not (work / 'fetched.json').is_file(): raise InvalidReference('verified_evidence_required_before_cleanup')
    state = status(work, emit=False)
    if state['workerCount'] or state['taskState'] in ('Running', 'Queued'):
        raise InvalidReference('live_reference_cleanup_refused')
    p = profile(work); root = p['windowsRoot']
    value = shell(work, 'cleanup', f"""
    $r='{root}';$owner=Get-Content ($r+'\\owner.json') -Raw|ConvertFrom-Json
    if($owner.windowsRoot -ne $r -or $owner.identifier -ne '{p['identifier']}'){{throw 'owned_root_binding_changed'}}
    $items=@(Get-Item -LiteralPath $r)+@(Get-ChildItem -LiteralPath $r -Force -Recurse)
    if(@($items|Where-Object {{$_.Attributes -band [IO.FileAttributes]::ReparsePoint}}).Count){{throw 'reparse_cleanup_refused'}}
    $task=Get-ScheduledTask -TaskName '{p['taskName']}' -ErrorAction SilentlyContinue
    if($task -and ([string]$task.State -in @('Running','Queued'))){{throw 'live_task_cleanup_refused'}}
    if($task){{Unregister-ScheduledTask -TaskName '{p['taskName']}' -Confirm:$false}}
    Remove-Item -LiteralPath $r -Recurse -Force
    @{{ownRootAbsent=(-not(Test-Path -LiteralPath $r));ownTaskAbsent=(-not[bool](Get-ScheduledTask -TaskName '{p['taskName']}' -ErrorAction SilentlyContinue))}}|ConvertTo-Json -Compress
    """, timeout=45)
    save(work, 'cleanup.json', value); print(json.dumps(value))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'start', 'status', 'fetch', 'cleanup'))
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--native-probe', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        if args.source is None: parser.error('--source is required for prepare')
        prepare(args.work, args.source, args.native_probe)
    else: {'start': start, 'status': status, 'fetch': fetch, 'cleanup': cleanup}[args.action](args.work)


if __name__ == '__main__': main()
