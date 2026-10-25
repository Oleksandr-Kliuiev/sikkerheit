"""Freeze a qualified Windows agent plus isolated security fixtures; no backend/VPS changes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import uuid
import zipfile

from windows_remote import WindowsRemote, HOST, OPTIONS
from windows_vps_package import stage, build_one

ROOT = Path(__file__).resolve().parents[2]
PREVIOUS = ROOT / '.dev/windows-tailscale-20261024-compat'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(work):
    lab = json.loads((work / 'lab.json').read_text())
    pre = json.loads((work / 'preflight.json').read_text())
    if pre['agentPresent'] or pre['wmi'] != 'Running' or json.loads(pre['serve']) != {}:
        raise ValueError('Clean agent and empty Serve baseline required')
    kit = work / 'package'
    kit.mkdir(mode=0o700)
    source = PREVIOUS / 'msi-kit/releases/0.3.3/publish'
    shutil.copytree(source, kit / 'payload')
    shutil.copytree(PREVIOUS / 'msi-kit/Native', kit / 'Native')
    shutil.copytree(work / 'probe', kit / 'probe')
    for name in ['Sikkerheit.Agent.dll', 'Sikkerheit.Agent.Collectors.dll', 'Sikkerheit.Contracts.dll']:
        if sha(source / name) != sha(kit / 'probe' / name):
            raise ValueError('Fixture must load exact qualified production assemblies: ' + name)
    for name in ['MsiLab.Common.ps1', 'VpsEnrollment.Common.ps1', 'TailscaleBaseline.ps1',
                 'Run-SecurityQualification.ps1', 'SecurityQualification.Common.ps1']:
        shutil.copyfile(ROOT / 'tools/windows-lab' / name, kit / name)
    origin = 'https://' + pre['dns'].rstrip('.') + ':8443/'
    if lab.get('localHttpsOrigin'):
        if lab['localHttpsOrigin'] != 'https://macbook-pro-oleksandr.tail12766b.ts.net:8443/':
            raise ValueError('Only the owned Mac HTTPS fixture is allowed')
        origin = lab['localHttpsOrigin']
    profile = {'identifier': lab['identifier'], 'windowsRoot': 'C:\\ProgramData\\SikkerheitLabAccess\\vps-v2-' + lab['identifier'],
        'scenario': 'security', 'platform': 'windows', 'architecture': 'x64', 'version': '0.3.3',
        'origin': origin, 'operatorSid': pre['user'], 'loopbackPort': 29843,
        'faultClsid': lab['faultClsid'], 'rebootAllowed': False, 'msiSha256': None, 'productCode': None}
    profile['externalLabHttps'] = bool(lab.get('localHttpsOrigin'))
    if profile['externalLabHttps']:
        profile['localHttpsAddress'] = '100.121.205.38'
    files = {p.relative_to(kit).as_posix(): sha(p) for p in sorted(kit.rglob('*')) if p.is_file()}
    (kit / 'manifest.json').write_text(json.dumps({'files': files}, indent=2) + '\n')
    (kit / 'profile.json').write_text(json.dumps(profile, indent=2) + '\n')
    (kit / 'owner.txt').write_text(lab['identifier'] + '\n')
    (work / 'windows-profile.json').write_text(json.dumps(profile, indent=2) + '\n')
    with zipfile.ZipFile(work / 'payload.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(kit.rglob('*')):
            if path.is_symlink():
                raise ValueError('Linked input refused')
            if path.is_file(): archive.write(path, path.relative_to(kit).as_posix())
    (work / 'package-transport.json').write_text(json.dumps({'files': len(files), 'archiveSha256': sha(work / 'payload.zip')}, indent=2) + '\n')
    print(json.dumps({'prepared': True, 'files': len(files), 'qualifiedProductionAssembliesUnchanged': True, 'installed': False}))


def build(work):
    proof = build_one(work, '0.3.3')
    p = json.loads((work / 'windows-profile.json').read_text())
    p.update(msiSha256=proof['msiSha256'], productCode=proof['productCode'])
    (work / 'windows-profile.json').write_text(json.dumps(p, indent=2) + '\n')
    (work / 'windows-msi-build.json').write_text(json.dumps(proof, indent=2) + '\n')
    WindowsRemote(work).upload(work / 'windows-profile.json', p['windowsRoot'].replace('\\', '/') + '/profile.json', 'security-msi-profile')
    print(json.dumps(proof))


def retry(work, previous):
    """Clone only verified inputs from a completed clean attempt, never runtime data or canaries."""
    previous = WindowsRemote(previous).work
    review = json.loads((previous / 'evidence-review.json').read_text())
    if review['baselineChanged'] or not json.loads((previous / 'independent-postflight.json').read_text())['passed']:
        raise ValueError('Independent clean postflight and unchanged baseline required')
    old = json.loads((previous / 'windows-profile.json').read_text()); remote = WindowsRemote(previous)
    code = "$r='" + old['windowsRoot'] + "';if((Get-Content ($r+'\\owner.txt') -Raw).Trim() -ne '" + old['identifier'] + "'){throw 'Owner mismatch'};"
    code += "if(-not(Test-Path ($r+'\\result.json')) -or (Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue)){throw 'Completed main required'};"
    code += "if(Get-ScheduledTask ('Sikkerheit-Windows-Security-" + old['identifier'] + "') -ErrorAction SilentlyContinue){throw 'Task remains'};"
    code += "$live=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith(($r+'\\probe\\'),[StringComparison]::OrdinalIgnoreCase)});if($live.Count){throw 'Probe remains'}"
    remote.ps(code, 'retry-clean-guard')
    if (work / 'package').exists(): raise ValueError('Fresh local attempt required')
    for name in ['preflight.json', 'execution-approval.json', 'local-ingress.private.json']:
        shutil.copyfile(previous / name, work / name)
    lab = json.loads((previous / 'lab.json').read_text()); lab.update(identifier=uuid.uuid4().hex, faultClsid=str(uuid.uuid4()))
    (work / 'lab.json').write_text(json.dumps(lab, indent=2) + '\n')
    p = {**old, 'identifier': lab['identifier'], 'faultClsid': lab['faultClsid'],
        'windowsRoot': 'C:\\ProgramData\\SikkerheitLabAccess\\vps-v2-' + lab['identifier']}
    (work / 'windows-profile.json').write_text(json.dumps(p, indent=2) + '\n')
    shutil.copytree(previous / 'package', work / 'package'); shutil.copytree(previous / 'probe', work / 'probe')
    kit = work / 'package'; old_manifest = json.loads((kit / 'manifest.json').read_text())
    changes = {}
    for source in (work / 'probe').iterdir():
        if not source.is_file(): continue
        name = 'probe/' + source.name; digest = sha(source)
        if old_manifest['files'].get(name) != digest:
            changes[name] = digest
            remote.command(['scp', *OPTIONS, str(source), HOST + ':' + old['windowsRoot'].replace('\\', '/') + '/' + name], 'retry-probe-' + source.name)
        shutil.copyfile(source, kit / name)
    (previous / ('retry-tool-refresh-' + lab['identifier'] + '.json')).write_text(json.dumps({'newToolHashes': changes, 'originalMainPackagePreservedLocally': True}, indent=2) + '\n')
    (kit / 'profile.json').write_text(json.dumps(p, indent=2) + '\n'); (kit / 'owner.txt').write_text(lab['identifier'] + '\n')
    if sha(kit / 'Sikkerheit.Agent.msi') != p['msiSha256']: raise ValueError('Exact MSI required')
    files = {f.relative_to(kit).as_posix(): sha(f) for f in sorted(kit.rglob('*')) if f.is_file() and f.name not in ['manifest.json', 'profile.json', 'owner.txt']}
    manifest = kit / 'manifest.json'; manifest.write_text(json.dumps({'files': files}, indent=2) + '\n')
    remote.upload(manifest, old['windowsRoot'].replace('\\', '/') + '/retry-inputs.next.json', 'retry-manifest')
    code = r'''$from='__FROM__';$r='__ROOT__';if(Test-Path $r){throw 'Fresh root required'}
if((Get-Item $from).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked source refused'}
[void](New-Item -ItemType Directory -Path $r);& icacls.exe $r /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;if($LASTEXITCODE -ne 0){throw 'Protected staging required'}
Set-Content ($r+'\owner.txt') '__ID__' -Encoding ASCII
$m=Get-Content ($from+'\retry-inputs.next.json') -Raw|ConvertFrom-Json
foreach($entry in $m.files.PSObject.Properties){
 if($entry.Name.Contains('..') -or $entry.Name.Contains(':') -or $entry.Name.StartsWith('/')){throw 'Unsafe path'}
 $source=Join-Path $from $entry.Name;if((Get-Item $source).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input refused'}
 if((Get-FileHash $source).Hash.ToLowerInvariant() -cne $entry.Value){throw ('Input changed: '+$entry.Name)}
 $dest=Join-Path $r $entry.Name;$parent=Split-Path $dest;if(-not(Test-Path $parent)){[void](New-Item -ItemType Directory -Path $parent -Force)}
 Copy-Item -LiteralPath $source -Destination $dest
}
Copy-Item ($from+'\retry-inputs.next.json') ($r+'\manifest.json')
@{copiedFrozenFiles=@($m.files.PSObject.Properties).Count;noRuntimeDataCopied=$true}|ConvertTo-Json -Compress
'''.replace('__FROM__', old['windowsRoot']).replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    target = WindowsRemote(work); value = json.loads(target.ps(code, 'clone-clean-inputs'))
    target.upload(work / 'windows-profile.json', p['windowsRoot'].replace('\\', '/') + '/profile.json', 'retry-profile')
    (work / 'retry-clone.json').write_text(json.dumps(value, indent=2) + '\n'); print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'stage', 'build', 'retry'])
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--previous', type=Path)
    args = parser.parse_args()
    work = WindowsRemote(args.work).work
    if args.mode == 'retry':
        if not args.previous: parser.error('--previous is required for retry')
        retry(work, args.previous)
    else: {'prepare': prepare, 'stage': stage, 'build': build}[args.mode](work)
