"""Owned Windows GUI/RDP test; no reboot, existing-user logoff, RDP-policy or firewall changes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import zipfile

from windows_remote import WindowsRemote, ROOT, HOST, OPTIONS
from windows_vps_package import stage, sha
from windows_rdp_proof import verify
from windows_rdp_baseline import compare


def prepare(work):
    p = json.loads((work / 'windows-profile.json').read_text())
    if not json.loads((work / 'execution-approval.json').read_text())['approved'] or p['origin'] != 'https://127.0.0.1:29845/' or p['rebootAllowed']:
        raise ValueError('Approved loopback-only lab without reboot required')
    previous = ROOT / '.dev/windows-tailscale-20261024-compat/msi-kit'
    kit = work / 'package'; kit.mkdir(mode=0o700)
    shutil.copytree(previous / 'releases/0.3.3/publish', kit / 'payload')
    shutil.copytree(previous / 'Native', kit / 'Native')
    shutil.copytree(work / 'probe', kit / 'probe')
    names = ['MsiLab.Common.ps1', 'VpsEnrollment.Common.ps1', 'TailscaleBaseline.ps1',
        'SecurityQualification.Common.ps1', 'StandaloneUser.Common.ps1', 'Run-RdpUser.ps1', 'RdpAccessWindow.cs', 'RdpFirstLogon.Common.ps1', 'Build-RdpMsi.ps1']
    for name in names: shutil.copyfile(ROOT / 'tools/windows-lab' / name, kit / name)
    files = {f.relative_to(kit).as_posix(): sha(f) for f in kit.rglob('*') if f.is_file()}
    (kit / 'manifest.json').write_text(json.dumps({'files': files}, indent=2) + '\n')
    (kit / 'profile.json').write_text(json.dumps(p, indent=2) + '\n')
    (kit / 'owner.txt').write_text(p['identifier'] + '\n')
    with zipfile.ZipFile(work / 'payload.zip', 'x', compression=zipfile.ZIP_DEFLATED) as z:
        for f in kit.rglob('*'):
            if f.is_file(): z.write(f, f.relative_to(kit).as_posix())
    (work / 'package-transport.json').write_text(json.dumps({'archiveSha256': sha(work / 'payload.zip'), 'files': len(files)}))
    stage(work)
    remote = WindowsRemote(work); r = p['windowsRoot']
    value = json.loads(remote.ps("& '" + r + "\\Build-RdpMsi.ps1' -LabRoot '" + r + "'; Get-Content '" + r + "\\build-result.json' -Raw", 'windows-msi-file-build', timeout=300))
    if not value['nativeDatabaseChecksPassed'] or value['installed']: raise ValueError('MSI preparation failed')
    p.update(msiSha256=value['msiSha256'], productCode=value['productCode'])
    (work / 'windows-profile.json').write_text(json.dumps(p, indent=2) + '\n')
    (work / 'windows-msi-build.json').write_text(json.dumps(value, indent=2) + '\n')
    remote.upload(work / 'windows-profile.json', r.replace('\\', '/') + '/profile.json', 'windows-profile-final')


BASELINE = r'''
. ($r+'\TailscaleBaseline.ps1');. ($r+'\SecurityQualification.Common.ps1');. ($r+'\StandaloneUser.Common.ps1')
function Get-RdpBaseline {
 $b=Get-StandaloneBaseline
 $b.rdpUsers=@(Get-LocalGroupMember -SID 'S-1-5-32-555'|ForEach-Object {$_.SID.Value}|Sort-Object)
 $b.rdp=@{deny=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections;
  nla=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication;
  securityLayer=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').SecurityLayer}
 return $b
}
'''


def phase(work, action):
    p = json.loads((work / 'windows-profile.json').read_text()); r = p['windowsRoot']; id_ = p['identifier']
    if action == 'prepare' and not json.loads((work / 'execution-approval.json').read_text())['approved']:
        raise ValueError('Explicit lab authorization required')
    code = "$r='" + r + "';if((Get-Content ($r+'\\owner.txt') -Raw).Trim() -cne '" + id_ + "'){throw 'Owner mismatch'}\n"
    if action == 'prepare':
        code += BASELINE + r'''
if(Test-Path ($r+'\before.json')){throw 'Fresh baseline required'}
Get-RdpBaseline|ConvertTo-Json -Depth 40|Set-Content ($r+'\before.json') -Encoding UTF8
$cert=Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
$thumb=$cert.SSLCertificateSHA1Hash
$item=Get-ChildItem 'Cert:\LocalMachine\Remote Desktop'|Where-Object {$_.Thumbprint -ceq $thumb}
if(-not $item){throw 'Bound RDP certificate unavailable'}
@{sha1=$thumb;sha256=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($item.RawData))).Replace('-','').ToLowerInvariant();subject=$item.Subject;notAfter=$item.NotAfter.ToUniversalTime().ToString('o')}|ConvertTo-Json|Set-Content ($r+'\rdp-certificate.json') -Encoding UTF8
'''
    code += r'''
$name='Sikkerheit-Rdp-__ACTION__-__ID__'
if(Get-ScheduledTask $name -ErrorAction SilentlyContinue){throw 'Existing task refused'}
$a=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\System32\WindowsPowerShell\v1.0\powershell.exe') -Argument ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$r+'\Run-RdpUser.ps1" -LabRoot "'+$r+'" -Phase __ACTION__')
try{
 [void](Register-ScheduledTask -TaskName $name -Action $a -User SYSTEM -RunLevel Highest -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries))
 Start-ScheduledTask $name;$until=(Get-Date).AddMinutes(4)
 do{Start-Sleep -Milliseconds 500;$t=Get-ScheduledTask $name;$i=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $until){throw 'Phase deadline'}}while($t.State -eq 'Running' -or $i.LastRunTime.Year -lt 2026)
 if($i.LastTaskResult -ne 0){Get-Content ($r+'\phase-__ACTION__.json') -Raw;throw 'RDP phase failed'}
 Get-Content ($r+'\phase-__ACTION__.json') -Raw
}finally{if((Get-ScheduledTask $name -ErrorAction SilentlyContinue).State -ne 'Running'){Unregister-ScheduledTask $name -Confirm:$false}}
'''.replace('__ACTION__', action).replace('__ID__', id_)
    remote = WindowsRemote(work)
    controller = work / ('controller-' + action + '.ps1'); controller.write_text(code)
    remote.upload(controller, r.replace('\\', '/') + '/' + controller.name, 'upload-controller-' + action)
    value = json.loads(remote.ps("& '" + r + "\\" + controller.name + "'", 'rdp-' + action, timeout=270))
    (work / ('phase-' + action + '.json')).write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps(value))


def credential(work):
    p = json.loads((work / 'windows-profile.json').read_text()); r = p['windowsRoot']
    remote = WindowsRemote(work)
    raw = remote.ps("$r='" + r + "';if((Get-Content ($r+'\\owner.txt') -Raw).Trim() -cne '" + p['identifier'] + "'){throw 'Owner mismatch'};"
        "[IO.File]::ReadAllText($r+'\\rdp-credential.private.txt')", 'rdp-credential')
    (work / 'rdp-password.private.txt').write_text(raw)
    # The transport's private copy is redundant; no credential is returned to model or console.
    (work / 'rdp-credential.stdout.private').unlink()
    remote.ps("$r='" + r + "';Remove-Item ($r+'\\rdp-credential.private.txt') -Force;Get-Content ($r+'\\rdp-certificate.json') -Raw", 'rdp-cert-fetch')
    cert = json.loads((work / 'rdp-cert-fetch.stdout.private').read_text())
    (work / 'rdp-certificate.json').write_text(json.dumps(cert, indent=2) + '\n')
    print(json.dumps({'privateCredentialReady': True, 'remotePasswordFileRemoved': True, 'certificate': cert}))


def fetch(work):
    p = json.loads((work / 'windows-profile.json').read_text()); r = p['windowsRoot']; remote = WindowsRemote(work)
    code = "$r='" + r + "';" + BASELINE + r'''
Get-RdpBaseline|ConvertTo-Json -Depth 40|Set-Content ($r+'\after.json') -Encoding UTF8
Add-Type -AssemblyName System.IO.Compression;Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=$r+'\rdp-evidence.zip';$hashes=[ordered]@{}
$archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
try{foreach($file in @(Get-ChildItem $r -File|Where-Object {$_.Extension -in @('.json','.log')})){
 $hashes[$file.Name]=(Get-FileHash $file.FullName).Hash.ToLowerInvariant()
 [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$file.FullName,$file.Name)
}}finally{$archive.Dispose()}
@{sha256=(Get-FileHash $zip).Hash.ToLowerInvariant();files=$hashes}|ConvertTo-Json -Depth 10 -Compress
'''
    receipt = json.loads(remote.ps(code, 'rdp-fetch'))
    target = work / 'rdp-evidence.zip'
    remote.command(['scp', *OPTIONS, HOST + ':' + r.replace('\\', '/') + '/rdp-evidence.zip', str(target)], 'rdp-download')
    if sha(target) != receipt['sha256']: raise ValueError('Evidence hash mismatch')
    out = work / 'evidence'; out.mkdir(mode=0o700)
    with zipfile.ZipFile(target) as z:
        for f in z.infolist():
            if len(Path(f.filename).parts) != 1 or f.filename not in receipt['files']: raise ValueError('Unsafe evidence member')
            data = z.read(f)
            if hashlib.sha256(data).hexdigest() != receipt['files'][f.filename]: raise ValueError('File hash mismatch')
            (out / f.filename).write_bytes(data)
    read = lambda n: json.loads((out / (n + '.json')).read_text(encoding='utf-8-sig'))
    before, after = read('before'), read('after')
    baseline = compare(before, after); changed = baseline['baselineChanged']
    native = verify(read('rdp-proof'), read('account-owned')['sid'], p['operatorSid'], read('material-before-user'), read('material-after-user'))
    result = {'passed': not changed and read('rdp-proof')['passed'] and read('independent-postflight')['passed'] and read('rdp-console-restored')['passed'],
        **baseline, 'archiveSha256': receipt['sha256'], 'checks': len(read('rdp-proof')['checks']), 'nativeProof': native}
    (work / 'evidence-review.json').write_text(json.dumps(result, indent=2) + '\n')
    (work / 'return-manifest.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['package', 'prepare', 'verify', 'cleanup', 'credential', 'fetch'])
    parser.add_argument('--work', type=Path, required=True); args = parser.parse_args()
    work = WindowsRemote(args.work).work
    if args.mode == 'package': prepare(work)
    elif args.mode in ('prepare', 'verify', 'cleanup'): phase(work, args.mode)
    elif args.mode == 'credential': credential(work)
    else: fetch(work)
