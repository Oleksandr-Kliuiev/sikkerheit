"""Freeze and build the Windows installed-agent VPS laboratory without installing it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import zipfile

from windows_remote import WindowsRemote

ROOT = Path(__file__).resolve().parents[2]
PREVIOUS = ROOT / '.dev/windows-tailscale-20261024-compat'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(work):
    lab = json.loads((work / 'lab.json').read_text())
    previous = json.loads((PREVIOUS / 'msi-qualification.json').read_text())
    if not previous['passed'] or lab['platform'] != 'windows' or lab['configurationVersion'] != 2:
        raise ValueError('Qualified Windows source and v2 laboratory required')
    if lab['origin'] != 'https://sikkerheit-vps-win-lab-20261024.tail12766b.ts.net/':
        raise ValueError('Unexpected VPS origin')
    kit = work / 'package'
    kit.mkdir(mode=0o700)
    shutil.copytree(PREVIOUS / 'msi-kit/releases/0.3.3/publish', kit / 'payload')
    shutil.copytree(PREVIOUS / 'msi-kit/Native', kit / 'Native')
    if lab.get('scenario') == 'resilience':
        shutil.copytree(PREVIOUS / 'msi-kit/releases/0.3.4/publish', kit / 'payload-upgrade')
    for name in ['MsiLab.Common.ps1', 'LabSsh.Common.ps1', 'TailscaleBaseline.ps1']:
        shutil.copyfile(PREVIOUS / 'source/tools/windows-lab' / name, kit / name)
    helpers = ['Run-VpsEnrollment.ps1', 'VpsEnrollment.Common.ps1']
    if lab.get('scenario') == 'resilience':
        helpers += ['Run-VpsResilience.ps1', 'VpsResilience.Common.ps1']
    for name in helpers:
        shutil.copyfile(ROOT / 'tools/windows-lab' / name, kit / name)
    profile = {'identifier': lab['identifier'], 'organizationId': lab['organizationId'], 'origin': lab['origin'],
        'configurationVersion': 2, 'platform': 'windows', 'version': '0.3.3', 'architecture': 'x64',
        'windowsRoot': 'C:\\ProgramData\\SikkerheitLabAccess\\vps-v2-' + lab['identifier'],
        'msiSha256': None, 'productCode': None, 'checkIds': ['WIN-%03d' % i for i in range(1, 25)],
        'sourceManifestSha256': sha(PREVIOUS / 'frozen-source.json'), 'scope': 'SCM kill/recovery and real VPS v2; no reboot/trust changes'}
    if lab.get('scenario') == 'resilience':
        profile.update(scenario='resilience', workerEntry='Run-VpsResilience.ps1', scope='nonempty queue SCM recovery, registered upgrade, lost response exact retry to VPS')
        if lab.get('faultOwnerIdentifier'):
            profile['faultOwnerIdentifier'] = lab['faultOwnerIdentifier']
    files = {}
    for path in sorted(kit.rglob('*')):
        if path.is_symlink():
            raise ValueError('Linked package input refused')
        if path.is_file():
            files[path.relative_to(kit).as_posix()] = sha(path)
    (kit / 'manifest.json').write_text(json.dumps({'files': files}, indent=2) + '\n')
    (kit / 'profile.json').write_text(json.dumps(profile, indent=2) + '\n')
    (kit / 'owner.txt').write_text(lab['identifier'] + '\n')
    with zipfile.ZipFile(work / 'payload.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(kit.rglob('*')):
            if path.is_file():
                archive.write(path, path.relative_to(kit).as_posix())
    (work / 'windows-profile.json').write_text(json.dumps(profile, indent=2) + '\n')
    (work / 'package-transport.json').write_text(json.dumps({'files': len(files), 'archiveSha256': sha(work / 'payload.zip')}, indent=2) + '\n')
    print(json.dumps({'prepared': True, 'files': len(files), 'archiveBytes': (work / 'payload.zip').stat().st_size, 'installed': False}))


def stage(work):
    remote = WindowsRemote(work)
    profile = json.loads((work / 'windows-profile.json').read_text())
    transport = json.loads((work / 'package-transport.json').read_text())
    root = profile['windowsRoot']
    if sha(work / 'payload.zip') != transport['archiveSha256']:
        raise ValueError('Local payload archive changed')
    code = r"""$r='__ROOT__';if(Test-Path -LiteralPath $r){throw 'Fresh lab root required'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Existing agent refused'}
$parent=Split-Path $r;if(-not(Test-Path -LiteralPath $parent)){throw 'Existing lab parent required'}
if((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked parent refused'}
[void](New-Item -ItemType Directory -Path $r)
& icacls.exe $r /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
if($LASTEXITCODE -ne 0){throw 'Protected staging required'}
Set-Content -LiteralPath ($r+'\creation-owner.txt') -Value '__ID__' -Encoding ASCII
""".replace('__ROOT__', root).replace('__ID__', profile['identifier'])
    remote.ps(code, 'windows-create')
    remote.upload(work / 'payload.zip', root.replace('\\', '/') + '/payload.zip', 'windows-upload')
    code = r"""$r='__ROOT__'
if((Get-Content ($r+'\creation-owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if((Get-FileHash ($r+'\payload.zip')).Hash.ToLowerInvariant() -ne '__SHA__'){throw 'Transport SHA mismatch'}
Expand-Archive -LiteralPath ($r+'\payload.zip') -DestinationPath $r
$m=Get-Content ($r+'\manifest.json') -Raw|ConvertFrom-Json
foreach($entry in $m.files.PSObject.Properties){if((Get-FileHash (Join-Path $r $entry.Name)).Hash.ToLowerInvariant() -ne $entry.Value){throw 'Payload/helper SHA mismatch'}}
@{verified=$true;files=@($m.files.PSObject.Properties).Count;installed=$false}|ConvertTo-Json -Compress
""".replace('__ROOT__', root).replace('__ID__', profile['identifier']).replace('__SHA__', transport['archiveSha256'])
    value = json.loads(remote.ps(code, 'windows-verify'))
    (work / 'windows-upload-proof.json').write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps(value))


def build_one(work, version):
    remote = WindowsRemote(work)
    profile = json.loads((work / 'windows-profile.json').read_text())
    code = r"""$r='__ROOT__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Existing agent refused'}
$msi=Join-Path $r '__MSINAME__';if(Test-Path -LiteralPath $msi){throw 'Fresh MSI required'}
$null=& ($r+'\Native\Build-Msi.ps1') -Version '__VERSION__' -Manufacturer 'Sikkerheit Lab' -ServerUrl '__ORIGIN__' -Architecture x64 -PublishDirectory ($r+'\__PAYLOAD__') -Output $msi
$null=& ($r+'\Native\Test-Msi.ps1') -Path $msi -Architecture x64 -Version '__VERSION__'
$installer=New-Object -ComObject WindowsInstaller.Installer;$database=$installer.OpenDatabase($msi,0)
try {
 $view=$database.OpenView('SELECT `Value` FROM `Property` WHERE `Property`=''ProductCode''');$view.Execute();$product=[string]$view.Fetch().StringData(1);$view.Close()
}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database);[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)}
@{msiSha256=(Get-FileHash $msi).Hash.ToLowerInvariant();productCode=$product;nativeDatabaseChecksPassed=$true;installed=$false}|ConvertTo-Json -Compress
""".replace('__ROOT__', profile['windowsRoot']).replace('__ID__', profile['identifier']).replace('__ORIGIN__', profile['origin']).replace('__VERSION__', version).replace('__MSINAME__', 'Sikkerheit.Agent.msi' if version == '0.3.3' else 'Sikkerheit.Agent.upgrade.msi').replace('__PAYLOAD__', 'payload' if version == '0.3.3' else 'payload-upgrade')
    value = json.loads(remote.ps(code, 'windows-msi-build', timeout=300))
    if not value['nativeDatabaseChecksPassed'] or value['installed']:
        raise ValueError('MSI preparation proof incomplete')
    return value


def build(work):
    remote = WindowsRemote(work)
    profile = json.loads((work / 'windows-profile.json').read_text())
    value = build_one(work, '0.3.3')
    profile.update(msiSha256=value['msiSha256'], productCode=value['productCode'])
    (work / 'windows-msi-build.json').write_text(json.dumps(value, indent=2) + '\n')
    if profile.get('scenario') == 'resilience':
        upgrade = build_one(work, '0.3.4')
        profile['upgrade'] = upgrade
        (work / 'windows-msi-upgrade-build.json').write_text(json.dumps(upgrade, indent=2) + '\n')
    (work / 'windows-profile.json').write_text(json.dumps(profile, indent=2) + '\n')
    remote.upload(work / 'windows-profile.json', profile['windowsRoot'].replace('\\', '/') + '/profile.json', 'windows-profile-final')
    print(json.dumps({'base': value, 'upgrade': profile.get('upgrade')}))


def refresh_helpers(work):
    profile = json.loads((work / 'windows-profile.json').read_text())
    remote = WindowsRemote(work)
    remote.ps("$r='" + profile['windowsRoot'] + "';if((Get-Content ($r+'\\owner.txt') -Raw).Trim() -ne '" + profile['identifier'] + "'){throw 'Owner mismatch'};"
        "if(Test-Path ($r+'\\before.json')){throw 'Started worker inputs are immutable'};"
        "if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Installed service refused'}", 'helper-refresh-preflight')
    manifest_path = work / 'package/manifest.json'
    manifest = json.loads(manifest_path.read_text())
    changes = {}
    for name in ['Run-VpsEnrollment.ps1', 'VpsEnrollment.Common.ps1']:
        source = ROOT / 'tools/windows-lab' / name
        digest = sha(source)
        if manifest['files'][name] != digest:
            changes[name] = {'before': manifest['files'][name], 'after': digest}
            shutil.copyfile(source, work / 'package' / name)
            remote.upload(source, profile['windowsRoot'].replace('\\', '/') + '/' + name, 'helper-refresh-' + name)
            manifest['files'][name] = digest
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    remote.upload(manifest_path, profile['windowsRoot'].replace('\\', '/') + '/manifest.json', 'helper-refresh-manifest')
    (work / 'helper-refresh.json').write_text(json.dumps({'changed': changes, 'msiUnchanged': profile['msiSha256']}, indent=2) + '\n')
    print(json.dumps({'helpersRefreshed': len(changes), 'msiUnchanged': True}))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'stage', 'build', 'refresh'])
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = WindowsRemote(args.work).work
    {'prepare': prepare, 'stage': stage, 'build': build, 'refresh': refresh_helpers}[args.mode](work)
