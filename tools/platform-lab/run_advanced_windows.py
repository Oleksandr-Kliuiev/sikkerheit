"""Explicit existing Windows laboratory targets, frozen payload, LocalSystem tests and verified owned cleanup."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(target, payload, work):
    rid, arch = ('win-arm64', 'ARM64') if target == 'fusion-arm64' else ('win-x64', 'AMD64')
    payload = payload.resolve(strict=True)
    archive = payload / (rid + '.zip')
    if digest(archive) != (payload / (rid + '.sha256')).read_text().split()[0]:
        raise ValueError('Local frozen archive mismatch')
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    script = work / 'Run-StorageFaults.ps1'
    baseline = work / 'Baseline.ps1'
    shutil.copyfile(payload / 'Run-StorageFaults.ps1', script)
    shutil.copyfile(ROOT / 'tools/windows-lab/TailscaleBaseline.ps1', baseline)
    helper_hash = json.loads((payload / 'source-manifest.json').read_text()).get('helpers', {}).get('Run-StorageFaults.ps1')
    if helper_hash is not None and digest(script) != helper_hash:
        raise ValueError('Frozen runner mismatch')
    ident = uuid.uuid4().hex
    remote = 'C:/ProgramData/SikkerheitAdvancedUpload-' + ident
    worker = 'C:/ProgramData/SikkerheitAdvancedLab-' + ident
    name = 'Sikkerheit-StorageFaults-' + ident
    host = 'sikkerheit-lab' if target == 'fusion-arm64' else 'windows-tailscale'
    options = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=yes']
    if target == 'fusion-arm64':
        options = ['-F', str(ROOT / '.dev/fusion-lab/access/ssh_config'), *options]
    def command(args, label, timeout=600):
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=timeout)
        (work / (label + '.stdout.private')).write_bytes(result.stdout)
        (work / (label + '.stderr.private')).write_bytes(result.stderr)
        if result.returncode: raise ValueError('Failed native laboratory phase: ' + label)
        return result.stdout.decode('utf-8-sig').strip()
    def ps(code, label, timeout=600):
        script = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + code
        encoded = base64.b64encode(script.encode('utf-16le')).decode()
        return command(['ssh', *options, host, 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + encoded], label, timeout)
    metadata = {'target': target, 'runId': ident, 'rid': rid, 'archiveSha256': digest(archive), 'remote': remote,
                'installedAgentService': False, 'sourceManifestSha256': digest(payload / 'source-manifest.json'),
                'helpers': {'runner': digest(script), 'baseline': digest(baseline)}}
    (work / 'run.json').write_text(json.dumps(metadata, indent=2))
    created = False
    try:
        info = ps("[ordered]@{architecture=$env:PROCESSOR_ARCHITECTURE;native=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment').PROCESSOR_ARCHITECTURE;os=[Environment]::OSVersion.Version.ToString()}|ConvertTo-Json", 'preflight')
        context = json.loads(info)
        if context['architecture'] != arch or context['native'] != arch:
            raise ValueError('Native Windows architecture mismatch')
        ps(f"if(Test-Path -LiteralPath '{remote}'){{throw 'Fresh root required'}};New-Item -ItemType Directory -Path '{remote}'|Out-Null;"
           f"& icacls.exe '{remote}' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;"
           f"if($LASTEXITCODE -ne 0){{throw 'ACL failed'}};Set-Content -LiteralPath '{remote}/owner.txt' -Value '{ident}'", 'create')
        created = True
        for local, name_on_target in [(archive, 'payload.zip'), (script, 'Run-StorageFaults.ps1'), (baseline, 'Baseline.ps1')]:
            command(['scp', *options, str(local), host + ':' + remote + '/' + name_on_target], 'upload-' + name_on_target)
        checks = ''.join(f"if((Get-FileHash -LiteralPath '{remote}/{name_on_target}').Hash.ToLowerInvariant() -ne '{digest(local)}'){{throw 'Upload mismatch'}};"
                         for local, name_on_target in [(archive, 'payload.zip'), (script, 'Run-StorageFaults.ps1'), (baseline, 'Baseline.ps1')])
        ps(checks + f"Expand-Archive -LiteralPath '{remote}/payload.zip' -DestinationPath '{remote}/payload';. '{remote}/Baseline.ps1';"
           f"Get-TailscaleLabBaseline|ConvertTo-Json -Depth 40 -Compress|Set-Content -LiteralPath '{remote}/before.json' -Encoding UTF8", 'verify-before')
        # Failure still fetches evidence and executes the exact owned-root cleanup below.
        try:
            ps(f"& '{remote}/Run-StorageFaults.ps1' -Payload '{remote}/payload' -Output '{remote}/result' -ExpectedArchitecture {arch} -RunId '{ident}'", 'system-run')
        finally:
            ps(f". '{remote}/Baseline.ps1';Get-TailscaleLabBaseline|ConvertTo-Json -Depth 40 -Compress|Set-Content -LiteralPath '{remote}/after.json' -Encoding UTF8;"
               f"Compress-Archive -LiteralPath '{remote}/before.json','{remote}/after.json','{remote}/result' -DestinationPath '{remote}/return.zip';"
               f"(Get-FileHash -LiteralPath '{remote}/return.zip').Hash.ToLowerInvariant()", 'prepare-return')
            command(['scp', *options, host + ':' + remote + '/return.zip', str(work / 'return.zip')], 'download')
            expected = (work / 'prepare-return.stdout.private').read_text(encoding='utf-8-sig').strip()
            if digest(work / 'return.zip') != expected: raise ValueError('Return archive mismatch')
            with zipfile.ZipFile(work / 'return.zip') as evidence:
                if sum(i.file_size for i in evidence.infolist()) > 256 * 1024 * 1024: raise ValueError('Evidence exceeds limit')
                for member in evidence.infolist():
                    relative = Path(member.filename.replace('\\', '/'))
                    if relative.is_absolute() or '..' in relative.parts: raise ValueError('Unsafe returned path')
                    if not member.is_dir():
                        destination = work / 'evidence' / relative; destination.parent.mkdir(parents=True, exist_ok=True)
                        with evidence.open(member) as src, destination.open('xb') as dst: shutil.copyfileobj(src, dst)
        before = json.loads((work / 'evidence/before.json').read_text(encoding='utf-8-sig'))
        after = json.loads((work / 'evidence/after.json').read_text(encoding='utf-8-sig'))
        changes = [key for key in before if before[key] != after[key]]
        result = json.loads((work / 'evidence/result/context.json').read_text(encoding='utf-8-sig'))
        passed = result['passed'] and not changes
        (work / 'qualification.json').write_text(json.dumps({'passed': passed, 'baselineChanged': changes, 'context': result}, indent=2))
        if not passed: raise ValueError('Native cases or baseline did not pass')
    finally:
        if created:
            code = f"if((Get-Content -LiteralPath '{remote}/owner.txt').Trim() -ne '{ident}'){{throw 'Owner mismatch'}};"
            code += f"$task=Get-ScheduledTask -TaskName '{name}' -ErrorAction SilentlyContinue;if($task){{Stop-ScheduledTask -TaskName '{name}' -ErrorAction SilentlyContinue;Unregister-ScheduledTask -TaskName '{name}' -Confirm:$false}};"
            code += f"Get-CimInstance Win32_Process|Where-Object {{$_.ExecutablePath -and $_.ExecutablePath.StartsWith('{worker}/'.Replace('/','\\'),[StringComparison]::OrdinalIgnoreCase)}}|ForEach-Object {{Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue}};"
            code += f"if(Test-Path -LiteralPath '{worker}'){{Remove-Item -LiteralPath '{worker}' -Recurse -Force}};Remove-Item -LiteralPath '{remote}' -Recurse -Force;"
            code += f"[ordered]@{{taskRemoved=($null -eq (Get-ScheduledTask -TaskName '{name}' -ErrorAction SilentlyContinue));ownedRootsRemoved=(-not(Test-Path '{remote}') -and -not(Test-Path '{worker}'))}}|ConvertTo-Json"
            cleanup = json.loads(ps(code, 'cleanup'))
            (work / 'cleanup.json').write_text(json.dumps(cleanup, indent=2))
            if not all(cleanup.values()): raise ValueError('Owned cleanup incomplete')
    print('PASS: ' + str(work / 'qualification.json'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=['fusion-arm64', 'windows-x64'], required=True)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    run(args.target, args.payload, args.work.resolve())
