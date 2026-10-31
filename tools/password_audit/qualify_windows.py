"""Existing Windows x64 desktop qualification with a user-approved local portable Python archive.

Default is a local plan. --run uses only the existing windows-tailscale trust/key,
creates one private stage and Limited/Interactive task for the already logged-on
operator, and cleans only its own finished task and stage. No credentials or global
keyboard input, no user creation, browser reads, elevation, install or reboot.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
HOST = 'windows-tailscale'
OPTIONS = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
    '-o', 'AddKeysToAgent=no', '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o', 'ConnectTimeout=10']


def literal(value):
    return "'" + value.replace("'", "''") + "'"


class Remote:
    def __init__(self, work): self.work = work

    def command(self, args, label, data=None, timeout=120):
        result = subprocess.run(args, input=data, text=True, encoding='utf-8', capture_output=True, timeout=timeout)
        for suffix, value in [('stdout', result.stdout), ('stderr', result.stderr)]:
            (self.work / (label + '.' + suffix)).write_text(value)
        if result.returncode: raise RuntimeError('windows_qa_phase_failed_' + label)
        return result.stdout.lstrip('\ufeff').strip()

    def ps(self, code, label, timeout=120):
        bootstrap = "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';& ([ScriptBlock]::Create([Console]::In.ReadToEnd()))"
        return self.command(['ssh', *OPTIONS, HOST, 'powershell.exe -NoProfile -NonInteractive -EncodedCommand '
            + base64.b64encode(bootstrap.encode('utf-16le')).decode()], label, code, timeout)


def run(work, python_archive, approved_sha):
    if python_archive.is_symlink() or hashlib.sha256(python_archive.read_bytes()).hexdigest() != approved_sha:
        raise ValueError('approved_portable_python_hash_required')
    identifier = uuid.uuid4().hex
    work = work / ('windows-password-' + identifier); work.mkdir(mode=0o700)
    remote = Remote(work); files = {}
    with zipfile.ZipFile(work / 'payload.zip', 'x', zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((ROOT / 'tools/password_audit').rglob('*')):
            if path.is_file() and '__pycache__' not in path.parts and path.suffix in ('.py', '.json', '.ps1'):
                if path.is_symlink(): raise ValueError('source_symlink_refused')
                name = 'tools/password_audit/' + path.relative_to(ROOT / 'tools/password_audit').as_posix()
                files[name] = hashlib.sha256(path.read_bytes()).hexdigest(); archive.write(path, name)
        archive.write(python_archive, 'python.zip')
        files['python.zip'] = approved_sha
        archive.writestr('source-manifest.json', json.dumps(files))
    (work / 'source-manifest.json').write_text(json.dumps(files, indent=2))
    profile = json.loads(remote.ps(r'''
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$explorer=@(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'")
if($explorer.Count -ne 1 -or (Invoke-CimMethod -InputObject $explorer[0] -MethodName GetOwnerSid).Sid -cne $sid.Value){throw 'single_existing_operator_desktop_required'}
$r=Join-Path ([IO.Path]::GetTempPath()) ''' + literal('SikkerheitPassword-' + identifier) + r'''
if(Test-Path $r){throw 'fresh_stage_required'}
[void][IO.Directory]::CreateDirectory($r)
$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
foreach($id in @($sid.Value,'S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($id),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
[IO.Directory]::SetAccessControl($r,$acl);[IO.File]::WriteAllText(($r+'\owner.txt'),''' + literal(identifier) + r''')
@{root=$r;sid=$sid.Value;session=$explorer[0].SessionId}|ConvertTo-Json -Compress
''', 'stage'))
    root = profile['root']; name = 'Sikkerheit-Password-' + identifier
    if not re.fullmatch(r'C:\\Users\\[^\\\r\n]+\\AppData\\Local\\Temp\\SikkerheitPassword-' + identifier, root):
        raise RuntimeError('unexpected_owned_stage')
    (work / 'remote.json').write_text(json.dumps(dict(profile, identifier=identifier, task=name), indent=2))
    remote.command(['scp', *OPTIONS, str(work / 'payload.zip'), HOST + ':' + root.replace('\\', '/') + '/payload.zip'], 'upload')
    digest = hashlib.sha256((work / 'payload.zip').read_bytes()).hexdigest()
    launch = "$env:SIKKERHEIT_WINDOWS_NATIVE='1';& " + literal(root + '\\python\\python.exe') \
        + ' -I ' + literal(root + '\\tools\\password_audit\\windows_probe.py') + ' ' + literal(root) \
        + ';[IO.File]::WriteAllText(' + literal(root + '\\exit.txt') + ',[string]$LASTEXITCODE)'
    arguments = '-NoProfile -EncodedCommand ' + base64.b64encode(launch.encode('utf-16le')).decode()
    code = '$r=' + literal(root) + ';$name=' + literal(name) + ';$sid=' + literal(profile['sid']) + r'''
if((Get-FileHash ($r+'\payload.zip')).Hash.ToLowerInvariant() -cne ''' + literal(digest) + r'''){throw 'archive_hash_mismatch'}
Expand-Archive ($r+'\payload.zip') -DestinationPath $r
$m=Get-Content ($r+'\source-manifest.json') -Raw|ConvertFrom-Json
foreach($p in $m.PSObject.Properties){if((Get-FileHash ($r+'\'+$p.Name)).Hash.ToLowerInvariant() -cne $p.Value){throw 'source_hash_mismatch'}}
Expand-Archive ($r+'\python.zip') -DestinationPath ($r+'\python')
if((Get-AuthenticodeSignature ($r+'\python\python.exe')).Status -ne 'Valid'){throw 'official_python_signature_required'}
if(Get-ScheduledTask $name -ErrorAction SilentlyContinue){throw 'fresh_task_required'}
$a=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\System32\WindowsPowerShell\v1.0\powershell.exe') -Argument ''' + literal(arguments) + r''' -WorkingDirectory $r
$p=New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
[void](Register-ScheduledTask -TaskName $name -Action $a -Principal $p -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 4)))
Start-ScheduledTask $name;$deadline=(Get-Date).AddSeconds(90)
do{Start-Sleep -Seconds 1;$t=Get-ScheduledTask $name;$i=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $deadline){throw 'qa_timeout_inspect_owned_task'}}while($t.State -eq 'Running' -or $i.LastRunTime.Year -lt 2026)
@{taskExitCode=$i.LastTaskResult;pythonExit=if(Test-Path ($r+'\exit.txt')){[IO.File]::ReadAllText($r+'\exit.txt')};passed=(Test-Path ($r+'\qualification.json'))}|ConvertTo-Json -Compress
'''
    status = json.loads(remote.ps(code, 'console-run'))
    # Preserve both passing and failing diagnostic evidence before the scoped cleanup.
    result = json.loads(remote.ps('$r=' + literal(root) + r''';$value=@{};foreach($n in @('qualification.json','context.json','native-tests.json','failed.txt','debug.json','exit.txt')){if(Test-Path ($r+'\'+$n)){$value[$n]=[IO.File]::ReadAllText($r+'\'+$n)}};$value|ConvertTo-Json -Compress''', 'evidence'))
    for filename, value in result.items(): (work / filename).write_text(value)
    cleanup = json.loads(remote.ps('$r=' + literal(root) + ';$name=' + literal(name) + r'''
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -cne ''' + literal(identifier) + r'''){throw 'owner_mismatch'}
$t=Get-ScheduledTask $name
if($t.State -eq 'Running' -or $t.Principal.RunLevel -ne 'Limited' -or $t.Actions.Count -ne 1 -or $t.Actions[0].Arguments -cne ''' + literal(arguments) + r'''){throw 'owned_task_guard_failed'}
if(@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -like ($r+'\*')}).Count){throw 'own_process_running'}
if(@(Get-ChildItem $r -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'reparse_refused'}
Unregister-ScheduledTask $name -Confirm:$false;Remove-Item -LiteralPath $r -Recurse -Force
@{stageRemoved=(-not(Test-Path $r));taskRemoved=(-not[bool](Get-ScheduledTask $name -ErrorAction SilentlyContinue))}|ConvertTo-Json -Compress
''', 'cleanup'))
    (work / 'cleanup.json').write_text(json.dumps(cleanup, indent=2))
    if status['pythonExit'] != '0' or not status['passed'] or not all(cleanup.values()):
        raise RuntimeError('native_windows_password_qualification_failed_evidence_preserved')
    return {'work': str(work), 'passed': True, 'pythonRemoved': True, 'sourceFiles': len(files)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--python-archive', type=Path, required=True)
    parser.add_argument('--python-sha256', required=True)
    parser.add_argument('--run', action='store_true')
    args = parser.parse_args(); os.umask(0o077)
    if not re.fullmatch(r'[a-f0-9]{64}', args.python_sha256): parser.error('approved SHA-256 required')
    if not args.run:
        print(json.dumps({'plan': True, 'host': HOST, 'downloads': False, 'newUsers': False, 'requiresUnlockedExistingDesktop': True})); return
    print(json.dumps(run(args.work.resolve(strict=True), args.python_archive.resolve(strict=True), args.python_sha256), indent=2))


if __name__ == '__main__': main()
