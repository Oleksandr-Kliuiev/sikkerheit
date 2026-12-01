"""Operate the owned Windows SYSTEM worker, with independent VPS proof before each signal."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

from windows_remote import WindowsRemote
from windows_vps_proof import verify_backend, verify_scm


def profile(work):
    value = json.loads((work / 'windows-profile.json').read_text())
    if not re.fullmatch('[a-f0-9]{32}', value['identifier']):
        raise ValueError('Invalid owner identifier')
    if value['windowsRoot'] != 'C:\\ProgramData\\SikkerheitLabAccess\\vps-v2-' + value['identifier']:
        raise ValueError('Owned Windows root required')
    return value


def checkpoint(work):
    p = profile(work)
    code = r"""$r='__ROOT__';$p=Join-Path $r 'checkpoint.json'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Test-Path -LiteralPath $p){Get-Content -LiteralPath $p -Raw}else{'{"phase":"waiting"}'}
""".replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    value = json.loads(WindowsRemote(work).ps(code, 'checkpoint'))
    (work / 'windows-checkpoint.json').write_text(json.dumps(value, indent=2) + '\n')
    if value['phase'] != 'waiting':
        if value['identifier'] != p['identifier']:
            raise ValueError('Checkpoint owner mismatch')
        saved = work / ('windows-' + value['phase'] + '.json')
        if not saved.exists():
            saved.write_text(json.dumps(value, indent=2) + '\n')
    return value


def attach(work):
    p = profile(work)
    secret = work / 'enrollment-secret.json'
    value = json.loads(secret.read_text())
    if value['organizationId'] != p['organizationId'] or value['origin'] != p['origin']:
        raise ValueError('Enrollment metadata mismatch')
    if not re.fullmatch('sikk_[A-Za-z0-9_-]{43}', value['enrollmentKey']):
        raise ValueError('Invalid enrollment format')
    remote = WindowsRemote(work)
    digest = hashlib.sha256(secret.read_bytes()).hexdigest()
    remote.upload(secret, p['windowsRoot'].replace('\\', '/') + '/enrollment-secret.json', 'enrollment-upload')
    code = r"""$r='__ROOT__';if((Get-FileHash ($r+'\enrollment-secret.json')).Hash.ToLowerInvariant() -ne '__SHA__'){throw 'Secret SHA mismatch'}
@{secretTransferVerified=$true}|ConvertTo-Json -Compress
""".replace('__ROOT__', p['windowsRoot']).replace('__SHA__', digest)
    proof = json.loads(remote.ps(code, 'enrollment-verify'))
    p['enrollmentSecretAttached'] = proof['secretTransferVerified']
    (work / 'windows-profile.json').write_text(json.dumps(p, indent=2) + '\n')
    print(json.dumps(proof))


def preflight(work, phase='preflight'):
    p = profile(work)
    code = r"""$r='__ROOT__';$name='Sikkerheit-Windows-Vps-Preflight-__ID__'
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'Existing preflight task refused'}
$worker=@'
$ErrorActionPreference='Stop';$r='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM required'}
. ($r+'\VpsEnrollment.Common.ps1')
$key=Get-VpsKeyProof
if($key.present -or (Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue)){throw 'Clean host required'}
$exe='C:\Program Files\Tailscale\tailscale.exe'
if(-not(Test-Path -LiteralPath $exe)){throw 'Existing Tailscale client required'}
$vpn=(& $exe status --json)|ConvertFrom-Json
if($LASTEXITCODE -ne 0 -or $vpn.BackendState -ne 'Running'){throw 'Existing Tailscale must already be connected'}
@{passed=$true;sid='S-1-5-18';defaultKeysAbsent=$true;tailnet=$vpn.CurrentTailnet.Name;magicDnsEnabled=$vpn.CurrentTailnet.MagicDNSEnabled;selfDns=$vpn.Self.DNSName}|ConvertTo-Json|Set-Content ($r+'\system-preflight.json') -Encoding UTF8
'@
$path=Join-Path $r 'preflight-worker.ps1';Set-Content -LiteralPath $path -Value $worker -Encoding UTF8
$action=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\System32\WindowsPowerShell\v1.0\powershell.exe') -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+$path+'"')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
try {
 [void](Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest)
 Start-ScheduledTask -TaskName $name;$until=(Get-Date).AddSeconds(60)
 do {Start-Sleep -Milliseconds 500;$task=Get-ScheduledTask -TaskName $name;$info=Get-ScheduledTaskInfo -TaskName $name;if((Get-Date) -gt $until){throw 'Preflight timeout'}} while($task.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
 if($info.LastTaskResult -ne 0){throw 'System preflight failed; inspect own worker'}
 Get-Content ($r+'\system-preflight.json') -Raw
}finally{if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){Unregister-ScheduledTask -TaskName $name -Confirm:$false}}
""".replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier'])
    if phase == 'postflight':
        code = code.replace('Preflight', 'Postflight').replace('system-preflight.json', 'system-postflight.json')
    value = json.loads(WindowsRemote(work).ps(code, 'system-' + phase))
    (work / ('system-' + phase + '.json')).write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps(value))


def start(work):
    p = profile(work)
    if not p.get('enrollmentSecretAttached') or not p.get('msiSha256') or not p.get('productCode'):
        raise ValueError('Built MSI and protected enrollment must be ready')
    entry = p.get('workerEntry', 'Run-VpsEnrollment.ps1')
    if entry not in ['Run-VpsEnrollment.ps1', 'Run-VpsResilience.ps1']:
        raise ValueError('Fixed worker entry required')
    code = r"""$r='__ROOT__';$id='__ID__';$name='Sikkerheit-Windows-Vps-'+$id
if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne $id){throw 'Owner mismatch'}
if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'Existing task refused'}
if(Test-Path ($r+'\before.json')){throw 'Existing run refused'}
if(Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue){throw 'Existing agent refused'}
. ($r+'\TailscaleBaseline.ps1');Get-TailscaleLabBaseline|ConvertTo-Json -Depth 35|Set-Content -LiteralPath ($r+'\before.json') -Encoding UTF8
[void](New-Item -ItemType Directory -Path ($r+'\control'))
$path=Join-Path $r 'worker.ps1'
$worker="& '"+$r+"\__ENTRY__' -LabRoot '"+$r+"' *> '"+$r+"\worker.private.log'"
Set-Content -LiteralPath $path -Value $worker -Encoding UTF8
$action=New-ScheduledTaskAction -Execute ($env:SystemRoot+'\System32\WindowsPowerShell\v1.0\powershell.exe') -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+$path+'"')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes __TASK_MINUTES__) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
[void](Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest)
Start-ScheduledTask -TaskName $name
@{started=$true;task=$name;operatorStartRequired=$true}|ConvertTo-Json -Compress
""".replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier']).replace('__ENTRY__', entry).replace('__TASK_MINUTES__', '40' if entry == 'Run-VpsResilience.ps1' else '30')
    value = json.loads(WindowsRemote(work).ps(code, 'start-system-worker'))
    (work / 'windows-worker-start.json').write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps(value))


def advance(work, name):
    p = profile(work)
    point = checkpoint(work)
    expected = {'start': 'system_ready', 'crash': 'first_delivered', 'second': 'scm_recovered', 'revoke': 'second_delivered'}
    if point['phase'] != expected[name]:
        raise ValueError('Unexpected worker checkpoint for ' + name)
    if name == 'start':
        ingress = json.loads((work / 'ingress-serve.json').read_text())
        if not ingress['serveEnabled'] or ingress['origin'] != p['origin']:
            raise ValueError('Authenticated exact HTTPS ingress required')
    else:
        source = 'first-vps' if name in ['crash', 'second'] else 'revoked-vps'
        proof = json.loads((work / (source + '.json')).read_text())
        summary = verify_backend(proof, point, p['organizationId'], 1 if name in ['crash', 'second'] else 2, revoked=name == 'revoke')
        (work / ('backend-gate-' + name + '.json')).write_text(json.dumps(summary, indent=2) + '\n')
        if name == 'second':
            scm = json.loads(WindowsRemote(work).ps("Get-Content -LiteralPath '" + p['windowsRoot'] + "\\scm.json' -Raw", 'scm-proof-gate'))
            (work / 'windows-scm.json').write_text(json.dumps(scm, indent=2) + '\n')
            (work / 'scm-verified.json').write_text(json.dumps(verify_scm(scm), indent=2) + '\n')
    code = r"""$r='__ROOT__';if((Get-Content ($r+'\owner.txt') -Raw).Trim() -ne '__ID__'){throw 'Owner mismatch'}
$path=Join-Path $r 'control\__COMMAND__.json';if(Test-Path -LiteralPath $path){throw 'Control already sent'}
@{identifier='__ID__';command='__COMMAND__'}|ConvertTo-Json -Compress|Set-Content -LiteralPath $path -Encoding UTF8
@{command='__COMMAND__';sent=$true}|ConvertTo-Json -Compress
""".replace('__ROOT__', p['windowsRoot']).replace('__ID__', p['identifier']).replace('__COMMAND__', name)
    value = json.loads(WindowsRemote(work).ps(code, 'advance-' + name))
    if name == 'crash':
        # A successful persisted first scan proves that the original agent consumed the secret.
        (work / 'enrollment-secret.json').unlink(missing_ok=True)
    print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['preflight', 'postflight', 'attach', 'start', 'checkpoint', 'advance'])
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--command', choices=['start', 'crash', 'second', 'revoke'])
    args = parser.parse_args()
    work = WindowsRemote(args.work).work
    if args.mode == 'checkpoint':
        point = checkpoint(work)
        print(json.dumps({'phase': point['phase'], 'sid': point.get('sid')}))
    elif args.mode == 'advance':
        if not args.command:
            raise ValueError('Control command required')
        advance(work, args.command)
    else:
        {'preflight': preflight, 'postflight': lambda w: preflight(w, 'postflight'), 'attach': attach, 'start': start}[args.mode](work)
