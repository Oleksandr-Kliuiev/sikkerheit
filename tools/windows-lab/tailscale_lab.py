"""Native x64 Windows lab over existing SSH. Temporary SYSTEM task, scoped test keys, no service install."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/windows-tailscale-20261023'
SSH_OPTIONS = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=15']
SSH = ['ssh', *SSH_OPTIONS, 'windows-tailscale']


def save(name, value):
    with (WORK / (name + '.json')).open('x') as output: json.dump(value, output, indent=2)


def command(args, phase, timeout=120):
    if (WORK / (phase + '.stdout.private')).exists(): phase += '-' + str(time.time_ns())
    with (WORK / (phase + '.stdout.private')).open('xb') as out, (WORK / (phase + '.stderr.private')).open('xb') as err:
        result = subprocess.run(args, stdout=out, stderr=err, timeout=timeout)
    if result.returncode: raise ValueError('phase_failed_' + phase)


def powershell(code, phase, timeout=120):
    code = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + code
    encoded = base64.b64encode(code.encode('utf-16le')).decode()
    command([*SSH, 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + encoded], phase, timeout)


def profile(): return json.loads((WORK / 'profile.json').read_text())


def freeze():
    import pipeline_qualification as q
    WORK.mkdir(mode=0o700, exist_ok=True)
    q.WORK = WORK; q.SOURCE = WORK / 'source'
    q.freeze()
    shared = {}
    for name in ['Certificates.cs', 'LoopbackServer.cs', 'LoopbackProxy.cs']:
        rel = Path('tools/macos/NetworkLab') / name
        target = q.SOURCE / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, target)
        shared[str(rel)] = hashlib.sha256(target.read_bytes()).hexdigest()
    save('shared-fixture-source', shared)


def build():
    source = WORK / 'source'
    command([str(Path.home() / '.dotnet/dotnet'), 'publish',
        str(source / 'tests/Sikkerheit.Agent.Tests/Sikkerheit.Agent.Tests.csproj'),
        '-c', 'Release', '-r', 'win-x64', '--self-contained', 'false', '-p:UseAppHost=true',
        '-p:RuntimeIdentifiers=win-x64', '-p:NuGetLockFilePath=obj/tailscale.lock.json', '-p:NuGetAudit=false',
        '--configfile', str(source / 'NuGet.Config'), '--disable-build-servers', '-p:UseSharedCompilation=false',
        '-m:1', '-o', str(WORK / 'payload'), '-v:q', '--nologo'], 'build', 300)
    print('Framework-dependent Windows x64 test payload built from frozen sources.')


def prepare():
    payload = WORK / 'payload'
    for name in ['Sikkerheit.Agent.Tests.exe', 'e_sqlite3.dll']:
        data = (payload / name).read_bytes()
        offset = int.from_bytes(data[60:64], 'little')
        if data[:2] != b'MZ' or data[offset:offset+4] != b'PE\0\0' or int.from_bytes(data[offset+4:offset+6], 'little') != 0x8664:
            raise ValueError('native_x64_payload_required_' + name)
    identifier = uuid.uuid4().hex
    root = 'C:\\ProgramData\\SikkerheitLabAccess\\pipeline-tailscale-' + identifier
    save('profile', {'identifier': identifier, 'windowsRoot': root, 'sshAlias': 'windows-tailscale',
        'createdAt': datetime.now(timezone.utc).isoformat(), 'temporarySystemTaskAndCngApproved': True,
        'installedService': False, 'cloudConnections': False})
    files = {}
    with zipfile.ZipFile(WORK / 'payload.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(payload.rglob('*')):
            if path.is_symlink(): raise ValueError('symlink_refused')
            if path.is_file():
                rel = path.relative_to(payload).as_posix()
                files[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
                archive.write(path, rel)
    scripts = {name: hashlib.sha256((ROOT / 'tools/windows-lab' / name).read_bytes()).hexdigest()
               for name in ['Run-TailscaleLab.ps1', 'TailscaleBaseline.ps1', 'LabSsh.Common.ps1']}
    save('transport', {'files': files, 'scripts': scripts,
        'zipSha256': hashlib.sha256((WORK / 'payload.zip').read_bytes()).hexdigest()})
    print(json.dumps({'files': len(files), 'archiveBytes': (WORK / 'payload.zip').stat().st_size, 'nativeX64Verified': True}))


def transfer():
    p = profile(); root = p['windowsRoot']
    powershell("$p='" + root + "';if(Test-Path -LiteralPath $p){throw 'Existing lab refused'};"
        "$parent=Split-Path $p;$created=-not(Test-Path -LiteralPath $parent);"
        "New-Item -ItemType Directory -Path $p|Out-Null;"
        "icacls $p /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;"
        "if($LASTEXITCODE -ne 0){throw 'Protected lab root required'};"
        "@{parentCreated=$created}|ConvertTo-Json", 'create-root')
    save('remote-created', json.loads((WORK / 'create-root.stdout.private').read_text(encoding='utf-8-sig')))
    mapping = [(WORK / 'payload.zip', 'payload.zip'), (WORK / 'profile.json', 'lab-owner.json'),
               (WORK / 'transport.json', 'transport.json')]
    mapping += [(ROOT / 'tools/windows-lab' / name, name) for name in
                ['Run-TailscaleLab.ps1', 'TailscaleBaseline.ps1', 'LabSsh.Common.ps1']]
    for index, (source, name) in enumerate(mapping):
        command(['scp', *SSH_OPTIONS, str(source), 'windows-tailscale:' + root.replace('\\', '/') + '/' + name],
                'upload-' + str(index), 180)
    verify_transfer()


def verify_transfer():
    root = profile()['windowsRoot']
    powershell("$r='" + root + "';$m=Get-Content ($r+'\\transport.json') -Raw|ConvertFrom-Json;"
        "if((Get-FileHash ($r+'\\payload.zip')).Hash.ToLowerInvariant() -ne $m.zipSha256){throw 'Archive hash mismatch'};"
        "foreach($f in $m.scripts.PSObject.Properties){if((Get-FileHash ($r+'\\'+$f.Name)).Hash.ToLowerInvariant() -ne $f.Value){throw 'Script hash mismatch'}};"
        ". ($r+'\\LabSsh.Common.ps1');Set-LabAdminAcl $r -Directory;"
        "Add-Type -AssemblyName System.IO.Compression.FileSystem;if(-not(Test-Path ($r+'\\payload'))){[IO.Compression.ZipFile]::ExtractToDirectory(($r+'\\payload.zip'),($r+'\\payload'))};"
        "foreach($f in $m.files.PSObject.Properties){if((Get-FileHash ($r+'\\payload\\'+$f.Name)).Hash.ToLowerInvariant() -ne $f.Value){throw 'Payload hash mismatch'}};"
        "@{filesVerified=@($m.files.PSObject.Properties).Count;scriptHashesVerified=$true}|ConvertTo-Json", 'verify-transfer')
    # xUnit's help command intentionally returns a nonzero usage code; this is not a test result.
    powershell("& '" + root + "\\payload\\Sikkerheit.Agent.Tests.exe' -?;exit 0", 'runner-help')
    print('Native x64 payload transferred and verified. No tests or SYSTEM task started.')


def run():
    root = profile()['windowsRoot']
    powershell("& '" + root + "\\Run-TailscaleLab.ps1' -LabRoot '" + root + "'", 'native-run', 1020)
    print('Native run finished; inspect private receipts before claiming success.')


def evidence():
    root = profile()['windowsRoot']
    powershell("$r='" + root + "';$names=@('result.json','native-tests.xml','native-tests.private.log','native-evidence.json',"
        "'loopback-result.json','before.json','after.json','lab-owner.json','transport.json','worker.ps1');"
        "$files=@($names|ForEach-Object {$p=Join-Path $r $_;if(Test-Path -LiteralPath $p){$p}});"
        "Compress-Archive -LiteralPath $files -DestinationPath ($r+'\\evidence.zip');@{files=$files.Count}|ConvertTo-Json", 'package-evidence')
    command(['scp', *SSH_OPTIONS, 'windows-tailscale:' + root.replace('\\', '/') + '/evidence.zip', str(WORK / 'evidence.zip')],
            'download-evidence', 180)
    target = WORK / 'evidence'; target.mkdir(mode=0o700)
    with zipfile.ZipFile(WORK / 'evidence.zip') as archive:
        for entry in archive.infolist():
            path = Path(entry.filename)
            if path.is_absolute() or len(path.parts) != 1 or entry.is_dir(): raise ValueError('unsafe_evidence')
        archive.extractall(target)
    for path in target.iterdir(): path.chmod(0o600)
    result = json.loads((target / 'result.json').read_text(encoding='utf-8-sig'))
    before = json.loads((target / 'before.json').read_text(encoding='utf-8-sig'))
    after = json.loads((target / 'after.json').read_text(encoding='utf-8-sig'))
    changed = [k for k in before if before[k] != after[k]]
    save('evidence-review', {'nativePassed': result['passed'], 'tests': result.get('tests'),
        'baselineChanged': changed, 'reviewedAt': datetime.now(timezone.utc).isoformat()})
    print(json.dumps({'nativePassed': result['passed'], 'tests': result.get('tests'), 'baselineChanged': changed}))


def cleanup():
    p = profile(); root = p['windowsRoot']; review = json.loads((WORK / 'evidence-review.json').read_text())
    if not review['nativePassed'] or review['baselineChanged']: raise ValueError('passing_evidence_required')
    remove_parent = json.loads((WORK / 'remote-created.json').read_text())['parentCreated']
    powershell("$r='" + root + "';$id='" + p['identifier'] + "';"
        "if($r -notmatch '^C:\\\\ProgramData\\\\SikkerheitLabAccess\\\\pipeline-tailscale-[a-f0-9]{32}$'){throw 'Wrong cleanup root'};"
        "if((Get-Content ($r+'\\lab-owner.json') -Raw|ConvertFrom-Json).identifier -ne $id){throw 'Foreign root refused'};"
        "if(Get-ScheduledTask -TaskName ('Sikkerheit-Tailscale-Lab-'+$id) -ErrorAction SilentlyContinue){throw 'Lab task remains'};"
        "$running=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith(($r+'\\'),[StringComparison]::OrdinalIgnoreCase)});"
        "if($running.Count){throw 'Owned payload still running'};"
        "$x=Get-Content ($r+'\\loopback-result.json') -Raw|ConvertFrom-Json;"
        "if(-not $x.cngKeyDeleted -or -not $x.runtimeDirectoryDeleted -or -not $x.temporaryTlsKeyDeleted){throw 'Key/runtime cleanup unconfirmed'};"
        "foreach($name in @('loopback-runtime','runtime-data')){if(Test-Path ($r+'\\'+$name)){throw 'Runtime material remains'}};"
        "Remove-Item -LiteralPath $r -Recurse -Force;"
        + ("$parent=Split-Path $r;if(@(Get-ChildItem -LiteralPath $parent -Force).Count -eq 0){Remove-Item -LiteralPath $parent};" if remove_parent else '')
        + "@{ownedRootRemoved=(-not(Test-Path -LiteralPath $r));temporaryTaskRemoved=$true;ownedProcessesRemaining=0;testKeysCleanupConfirmed=$true}|ConvertTo-Json", 'cleanup-root')
    value = json.loads((WORK / 'cleanup-root.stdout.private').read_text(encoding='utf-8-sig'))
    save('cleanup', value); print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['freeze', 'build', 'prepare', 'transfer', 'verify-transfer', 'run', 'evidence', 'cleanup'])
    parser.add_argument('--work', type=Path, default=WORK, help='New private directory under repository .dev/')
    args = parser.parse_args()
    WORK = args.work.resolve()
    if WORK.parent != ROOT / '.dev' or not WORK.name.startswith('windows-tailscale-'):
        raise ValueError('dedicated_repository_lab_workspace_required')
    mode = args.mode
    {'freeze': freeze, 'build': build, 'prepare': prepare, 'transfer': transfer, 'verify-transfer': verify_transfer,
     'run': run, 'evidence': evidence, 'cleanup': cleanup}[mode]()
