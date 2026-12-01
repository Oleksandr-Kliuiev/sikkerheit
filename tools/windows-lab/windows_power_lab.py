"""One explicitly approved Windows reboot with frozen synthetic protected state."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import uuid
import zipfile

from windows_remote import WindowsRemote, ROOT
from windows_vps_package import stage


def save(work, name, value):
    (work / (name + '.json')).write_text(json.dumps(value, indent=2) + '\n')


def profile(work):
    p = json.loads((work / 'windows-profile.json').read_text())
    if p['scenario'] != 'power-reboot' or p['rebootAllowed'] is not True:
        raise ValueError('Explicit power qualification required')
    return p


def prepare(work):
    if not json.loads((work / 'execution-approval.json').read_text())['rebootAllowed']:
        raise ValueError('Reboot authorization missing')
    old = ROOT / '.dev/windows-vps-v2-20261024-rdp-session/package'
    kit = work / 'package'
    kit.mkdir(mode=0o700)
    for name in ('payload', 'Native'):
        shutil.copytree(old / name, kit / name)
    shutil.copytree(work / 'probe', kit / 'probe')
    for name in ('Sikkerheit.Agent.dll', 'Sikkerheit.Agent.Collectors.dll', 'Sikkerheit.Contracts.dll'):
        if (kit / 'payload' / name).read_bytes() != (kit / 'probe' / name).read_bytes():
            raise ValueError('Probe must use exact qualified production assemblies')
    for name in ('MsiLab.Common.ps1', 'VpsEnrollment.Common.ps1', 'SecurityQualification.Common.ps1',
                 'TailscaleBaseline.ps1', 'Run-PowerReboot.ps1'):
        shutil.copyfile(ROOT / 'tools/windows-lab' / name, kit / name)
    id_ = uuid.uuid4().hex
    p = {'identifier': id_, 'windowsRoot': 'C:\\ProgramData\\SikkerheitLabAccess\\vps-v2-' + id_,
         'scenario': 'power-reboot', 'origin': 'https://127.0.0.1:29845/', 'rebootAllowed': True,
         'version': '0.3.3', 'architecture': 'x64', 'testUserName': 'SkNoUser_' + id_[:10],
         'publicRoot': 'C:\\Users\\Public\\SikkerheitPowerLab-' + id_}
    save(work, 'windows-profile', p)
    (kit / 'profile.json').write_text(json.dumps(p))
    (kit / 'owner.txt').write_text(id_ + '\n')
    files = {p.relative_to(kit).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in sorted(kit.rglob('*')) if p.is_file()}
    (kit / 'manifest.json').write_text(json.dumps({'files': files}, indent=2))
    with zipfile.ZipFile(work / 'payload.zip', 'x', compression=zipfile.ZIP_DEFLATED) as z:
        for f in sorted(kit.rglob('*')):
            if f.is_file(): z.write(f, f.relative_to(kit).as_posix())
    save(work, 'package-transport', {'archiveSha256': hashlib.sha256((work / 'payload.zip').read_bytes()).hexdigest()})
    print(json.dumps({'prepared': True, 'identifier': id_, 'files': len(files), 'rebooted': False}))


def build(work):
    p = profile(work)
    value = json.loads(WindowsRemote(work).ps("& '" + p['windowsRoot'] + "\\Run-PowerReboot.ps1' -LabRoot '" +
        p['windowsRoot'] + "' -Phase build;Get-Content '" + p['windowsRoot'] + "\\build-result.json' -Raw", 'power-msi-build', timeout=300))
    if not value['nativeDatabaseChecksPassed'] or value['installed']:
        raise ValueError('MSI build proof failed')
    p.update(value)
    save(work, 'windows-profile', p)
    save(work, 'windows-msi-build', value)
    WindowsRemote(work).upload(work / 'windows-profile.json', p['windowsRoot'].replace('\\', '/') + '/profile.json', 'power-profile')
    print(json.dumps(value))


def phase(work, mode):
    p = profile(work); root = p['windowsRoot']; name = 'Sikkerheit-Power-' + mode + '-' + p['identifier']
    code = "$r='" + root + "';$name='" + name + "'\n"
    code += r'''
if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'Fresh task required'}
$a=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\System32\WindowsPowerShell\v1.0\powershell.exe') -Argument ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$r+'\Run-PowerReboot.ps1" -LabRoot "'+$r+'" -Phase __MODE__')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 8) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
'''.replace('__MODE__', mode)
    if mode == 'verify':
        code += "[void](Register-ScheduledTask -TaskName $name -Action $a -Settings $settings -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest);@{armed=$true;task=$name}|ConvertTo-Json"
    else:
        code += r'''
try{
 [void](Register-ScheduledTask -TaskName $name -Action $a -Settings $settings -User SYSTEM -RunLevel Highest)
 Start-ScheduledTask $name;$until=(Get-Date).AddMinutes(8)
 do{Start-Sleep -Seconds 1;$t=Get-ScheduledTask $name;$i=Get-ScheduledTaskInfo $name;if((Get-Date)-gt $until){throw 'Task timeout'}}while($t.State -eq 'Running' -or $i.LastRunTime.Year -lt 2026)
 Get-Content ($r+'\phase-__MODE__.json') -Raw
 if($i.LastTaskResult -ne 0){throw 'SYSTEM power phase failed'}
}finally{if((Get-ScheduledTask $name -ErrorAction SilentlyContinue).State -ne 'Running'){Unregister-ScheduledTask $name -Confirm:$false}}
'''.replace('__MODE__', mode)
    controller = work / ('controller-power-' + mode + '.ps1')
    controller.write_text(code)
    remote = WindowsRemote(work)
    remote.upload(controller, root.replace('\\', '/') + '/' + controller.name, 'upload-power-controller-' + mode)
    value = json.loads(remote.ps("& '" + root + "\\" + controller.name + "'", 'power-' + mode, timeout=520))
    save(work, 'control-' + mode, value)
    print(json.dumps(value))


def reboot(work):
    p = profile(work)
    if not json.loads((work / 'control-prepare.json').read_text())['passed'] or not json.loads((work / 'control-verify.json').read_text())['armed']:
        raise ValueError('Successful SYSTEM preparation and startup verifier required')
    if (work / 'reboot-issued.json').exists():
        raise ValueError('A second reboot is forbidden')
    guard = json.loads(WindowsRemote(work).ps(r'''
$prefs=(& 'C:\Program Files\Tailscale\tailscale.exe' debug prefs)|ConvertFrom-Json
if($LASTEXITCODE -ne 0){throw 'Tailscale preferences unavailable'}
$status=(& 'C:\Program Files\Tailscale\tailscale.exe' status --json)|ConvertFrom-Json
if($LASTEXITCODE -ne 0){throw 'Tailscale status unavailable'}
@{unattended=($prefs.ForceDaemon -eq $true);wantRunning=($prefs.WantRunning -eq $true);
 online=($status.BackendState -ceq 'Running' -and $status.Self.Online -eq $true)}|ConvertTo-Json
''', 'immediate-reboot-guard'))
    save(work, 'immediate-reboot-guard', guard)
    if guard != {'unattended': True, 'wantRunning': True, 'online': True}:
        raise ValueError('Connected unattended Tailscale is mandatory before reboot')
    code = "$r='" + p['windowsRoot'] + "';$p=Get-Content ($r+'\\phase-prepare.json') -Raw|ConvertFrom-Json;"
    code += "if(-not $p.passed){throw 'Preparation failed'};"
    # /t 0 and no /f: never force-close the user's applications.
    code += "& shutdown.exe /r /t 0 /d p:4:1 /c 'Owner-authorized Sikkerheit lab reboot';if($LASTEXITCODE -ne 0){throw 'Reboot refused'}"
    save(work, 'reboot-issued', {'identifier': p['identifier'], 'attempts': 1, 'forceApplications': False})
    WindowsRemote(work).ps(code, 'power-reboot-request', timeout=30)
    print(json.dumps({'rebootRequested': True, 'forceApplications': False}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('mode', choices=['prepare', 'stage', 'build', 'seed', 'arm', 'reboot', 'cleanup'])
    args = parser.parse_args(); os.umask(0o077)
    work = WindowsRemote(args.work).work
    {'prepare': prepare, 'stage': stage, 'build': build, 'seed': lambda w: phase(w, 'prepare'),
     'arm': lambda w: phase(w, 'verify'), 'reboot': reboot, 'cleanup': lambda w: phase(w, 'cleanup')}[args.mode](work)
