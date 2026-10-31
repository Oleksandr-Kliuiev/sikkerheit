"""Plan by default. Explicitly approved Windows lab run of the exact tray payload, without installing anything."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('existing_update_lab', ROOT / 'tools/windows-update/qualify_windows.py')
existing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(existing)


def freeze(payload, work):
    if payload.is_symlink() or not payload.is_dir():
        raise ValueError('regular_publish_directory_required')
    manifest = {}
    with zipfile.ZipFile(work / 'payload.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(payload.rglob('*')):
            if path.is_symlink():
                raise ValueError('linked_payload_refused')
            if not path.is_file():
                continue
            name = path.relative_to(payload).as_posix()
            if not re.fullmatch(r'[A-Za-z0-9_./-]+', name) or '..' in name.split('/'):
                raise ValueError('unsupported_payload_name')
            manifest[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            archive.write(path, name)
    required = {'Sikkerheit.Agent.Tray.exe', 'Sikkerheit.Agent.Tray.dll', 'Sikkerheit.Agent.Status.dll', 'System.Windows.Forms.dll', 'coreclr.dll'}
    if not required <= manifest.keys():
        raise ValueError('self_contained_tray_required')
    (work / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def run(payload, parent):
    identifier = uuid.uuid4().hex
    work = parent / ('native-' + identifier)
    work.mkdir(mode=0o700)
    manifest = freeze(payload, work)
    sources = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
        for name in ('Sikkerheit.Agent.Tray', 'Sikkerheit.Agent.Status')
        for path in sorted((ROOT / 'src/Agent' / name).rglob('*'))
        if path.is_file() and not {'bin', 'obj'} & set(path.parts) and path.suffix in ('.cs', '.csproj', '.manifest')}
    (work / 'source-hashes.json').write_text(json.dumps(sources, indent=2) + '\n')
    lab = existing.Lab(work)
    literal = existing.literal
    code = "$p=Join-Path ([IO.Path]::GetTempPath()) 'SikkerheitTray-" + identifier + "';"
    code += "if(Test-Path -LiteralPath $p){throw 'existing_stage_refused'};"
    code += "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;"
    code += "if($sid.Value -eq 'S-1-5-18'){throw 'SYSTEM_UI_run_refused'};"
    code += "$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false);"
    code += "foreach($who in @($sid.Value,'S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($who),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))};"
    code += "[IO.Directory]::CreateDirectory($p,$acl)|Out-Null;[IO.File]::WriteAllText((Join-Path $p 'owner.txt')," + literal(identifier) + ");@{root=$p}|ConvertTo-Json -Compress"
    remote = json.loads(lab.ps(code, 'create-stage'))['root']
    if not re.fullmatch(r'[A-Za-z]:\\[^\r\n]+\\SikkerheitTray-' + identifier, remote):
        raise RuntimeError('unexpected_stage_path')
    (work / 'remote.json').write_text(json.dumps({'root': remote, 'identifier': identifier}, indent=2) + '\n')
    try:
        before = json.loads(lab.ps(existing.baseline(), 'baseline-before'))
        lab.command(['scp', *existing.OPTIONS, str(work / 'payload.zip'), existing.HOST + ':' + remote.replace('\\', '/') + '/payload.zip'], 'upload', timeout=240)
        lab.command(['scp', *existing.OPTIONS, str(work / 'manifest.json'), existing.HOST + ':' + remote.replace('\\', '/') + '/manifest.json'], 'upload-manifest', timeout=60)
        digest = hashlib.sha256((work / 'payload.zip').read_bytes()).hexdigest()
        manifest_digest = hashlib.sha256((work / 'manifest.json').read_bytes()).hexdigest()
        code = '$p=' + literal(remote) + ';'
        code += 'if((Get-FileHash (Join-Path $p "payload.zip")).Hash.ToLowerInvariant() -ne ' + literal(digest) + "){throw 'zip_mismatch'};"
        code += 'if((Get-FileHash (Join-Path $p "manifest.json")).Hash.ToLowerInvariant() -ne ' + literal(manifest_digest) + "){throw 'manifest_mismatch'};"
        code += "@{verified=$true}|ConvertTo-Json -Compress"
        lab.ps(code, 'verify-archives', timeout=60)
        code = '$p=' + literal(remote) + ';'
        code += "Expand-Archive -LiteralPath (Join-Path $p 'payload.zip') -DestinationPath (Join-Path $p 'app');"
        code += "@{expanded=$true}|ConvertTo-Json -Compress"
        lab.ps(code, 'expand-payload', timeout=180)
        code = '$p=' + literal(remote) + ';'
        code += 'if((Get-FileHash (Join-Path $p "manifest.json")).Hash.ToLowerInvariant() -ne ' + literal(manifest_digest) + "){throw 'manifest_mismatch'};"
        code += "$manifest=Get-Content -LiteralPath (Join-Path $p 'manifest.json') -Raw|ConvertFrom-Json;"
        code += "foreach($item in $manifest.PSObject.Properties){if((Get-FileHash (Join-Path (Join-Path $p 'app') $item.Name)).Hash.ToLowerInvariant() -ne $item.Value){throw 'file_mismatch'}};"
        code += "@{verified=@($manifest.PSObject.Properties).Count}|ConvertTo-Json -Compress"
        lab.ps(code, 'verify-payload', timeout=240)
        code = '$p=' + literal(remote) + ";$exe=Join-Path $p 'app\\Sikkerheit.Agent.Tray.exe';$out=Join-Path $p 'screens';"
        code += '$process=Start-Process -FilePath $exe -ArgumentList @(\'--verify-ui\',(\'"\'+$out+\'"\')) -PassThru;'
        code += "if(-not $process.WaitForExit(180000)){$process.Kill();$process.WaitForExit();throw 'UI_deadline'};"
        code += "$exit=$process.ExitCode;$resultFile=Join-Path $out 'result.json';if(-not(Test-Path -LiteralPath $resultFile)){throw ('UI_verification_exit_'+$exit)};"
        code += "$result=Get-Content -LiteralPath $resultFile -Raw|ConvertFrom-Json;$result|Add-Member -NotePropertyName exitCode -NotePropertyValue $exit; $result|ConvertTo-Json -Depth 4 -Compress"
        result = json.loads(lab.ps(code, 'ui-result', timeout=210))
        lab.ps('$p=' + literal(remote) + ";Compress-Archive -Path (Join-Path $p 'screens\\*') -DestinationPath (Join-Path $p 'screens.zip');"
            + "@{sha256=(Get-FileHash (Join-Path $p 'screens.zip')).Hash.ToLowerInvariant()}|ConvertTo-Json -Compress", 'pack-screens', timeout=120)
        lab.command(['scp', *existing.OPTIONS, existing.HOST + ':' + remote.replace('\\', '/') + '/screens.zip', str(work / 'screens.zip')], 'download', timeout=180)
        receipt = json.loads((work / 'pack-screens.stdout').read_text().lstrip('\ufeff'))
        if hashlib.sha256((work / 'screens.zip').read_bytes()).hexdigest() != receipt['sha256']:
            raise RuntimeError('screens_transport_mismatch')
        with zipfile.ZipFile(work / 'screens.zip') as archive:
            if any(not re.fullmatch(r'[A-Za-z0-9_.-]+', name) for name in archive.namelist()):
                raise RuntimeError('unexpected_screen_name')
            archive.extractall(work / 'screens')
        after = json.loads(lab.ps(existing.baseline(), 'baseline-after'))
        if before != after:
            raise RuntimeError('protected_baseline_changed')
        if any(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() != digest for path, digest in sources.items()):
            raise RuntimeError('source_changed_during_run')
        (work / 'native-result.json').write_text(json.dumps(result, indent=2) + '\n')
        if result['captures'] != 384 or result.get('interactionCaptures') != 32 or result['findings'] or result['exitCode'] != 0:
            raise RuntimeError('native_layout_findings')
        summary = {'captures': result['captures'], 'findings': result['findings'], 'protectedBaselinePreserved': True, 'installed': False}
        summary['interactionCaptures'] = result.get('interactionCaptures',0)
        (work / 'qualification.json').write_text(json.dumps(summary, indent=2) + '\n')
        return work, summary
    finally:
        code = '$p=' + literal(remote) + ';'
        code += "if((Split-Path $p -Leaf) -ne " + literal('SikkerheitTray-' + identifier) + "){throw 'cleanup_path_refused'};"
        code += "if([IO.File]::ReadAllText((Join-Path $p 'owner.txt')) -ne " + literal(identifier) + "){throw 'cleanup_owner_refused'};"
        code += "$busy=@(Get-CimInstance Win32_Process|Where-Object{$_.Name -eq 'Sikkerheit.Agent.Tray.exe' -and $_.ExecutablePath -and $_.ExecutablePath.StartsWith($p+'\\',[StringComparison]::OrdinalIgnoreCase)});"
        code += "if($busy.Count){throw 'own_UI_still_running'};Remove-Item -LiteralPath $p -Recurse -Force;@{removed=(-not(Test-Path -LiteralPath $p))}|ConvertTo-Json -Compress"
        cleanup = json.loads(lab.ps(code, 'cleanup'))
        (work / 'cleanup.json').write_text(json.dumps(cleanup) + '\n')
        if not cleanup.get('removed'):
            raise RuntimeError('stage_cleanup_failed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true')
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--work', type=Path, default=ROOT / '.dev/windows-tray-20261026')
    args = parser.parse_args()
    if not args.run:
        print(json.dumps({'mode': 'plan', 'host': existing.HOST, 'command': 'Sikkerheit.Agent.Tray.exe --verify-ui <new-owned-output>',
            'installs': False, 'changesServicesOrTasks': False, 'requiresPriorApproval': True}))
        return
    os.umask(0o077)
    args.work.mkdir(mode=0o700, exist_ok=True)
    work, result = run(args.payload, args.work)
    print(json.dumps({'work': str(work), **result}))


if __name__ == '__main__':
    main()
