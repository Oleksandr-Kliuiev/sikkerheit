"""Compare only owned native snapshots with allowlisted read-only operating system sources."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import orchestrate as lab

ROOT = Path(__file__).resolve().parents[2]
lab.WORK = ROOT / '.dev/platform-six-20261023/resource-qualified'

WINDOWS = r'''
$r=@{}
function Read-Lab($name,$code){try{$r[$name]=@{ok=$true;value=(& $code)}}catch{$r[$name]=@{ok=$false;error=$_.Exception.GetType().Name}}}
Read-Lab disk {Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"|Select-Object Size,FreeSpace}
Read-Lab bitlocker {Get-BitLockerVolume -MountPoint C:|Select-Object VolumeStatus,ProtectionStatus,EncryptionPercentage}
Read-Lab defender {Get-MpComputerStatus|Select-Object RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,IsTamperProtected}
Read-Lab firewall {@(Get-NetFirewallProfile|Select-Object Name,Enabled)}
Read-Lab boot {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')}
Read-Lab secureboot {Confirm-SecureBootUEFI}
Read-Lab os {Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'|Select-Object EditionID,DisplayVersion,CurrentBuildNumber,UBR}
Read-Lab tpm {Get-Tpm|Select-Object TpmPresent,TpmEnabled,TpmActivated}
Read-Lab rdp {Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'|Select-Object fDenyTSConnections}
Read-Lab nla {(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication}
Read-Lab smb {Get-SmbServerConfiguration|Select-Object EnableSMB1Protocol}
Read-Lab login {Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'|Select-Object EnableLUA,InactivityTimeoutSecs}
Read-Lab accounts {@(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount = TRUE'|Select-Object SID,Disabled,PasswordRequired,PasswordExpires)}
Read-Lab guard {Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard|Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning}
Read-Lab services {@(Get-CimInstance Win32_Service -Filter "Name='RemoteRegistry' OR Name='TlntSvr' OR Name='SNMP'"|Select-Object Name,State,StartMode)}
Read-Lab client {if(Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'){(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10').Start}else{4}}
$r|ConvertTo-Json -Depth 9
'''

MACOS = r'''
import json,subprocess,os
def run(args):
 r=subprocess.run(args,capture_output=True,timeout=20)
 return {'ok':r.returncode==0,'exitCode':r.returncode,'text':r.stdout.decode().strip()}
s=os.statvfs('/')
r={'disk':{'ok':True,'total':s.f_blocks*s.f_frsize,'free':s.f_bavail*s.f_frsize}}
commands={'filevault':['/usr/bin/fdesetup','status'],'firewall':['/usr/libexec/ApplicationFirewall/socketfilterfw','--getglobalstate'],
 'gatekeeper':['/usr/sbin/spctl','--status'],'sip':['/usr/bin/csrutil','status'],
 'admins':['/usr/bin/dscl','.','-read','/Groups/admin','GroupMembership'],
 'version':['/usr/bin/sw_vers','-productVersion'],'build':['/usr/bin/sw_vers','-buildVersion'],'architecture':['/usr/bin/uname','-m']}
for name,args in commands.items():r[name]=run(args)
for key in ['AutomaticCheckEnabled','AutomaticDownload','CriticalUpdateInstall']:
 r[key]=run(['/usr/bin/defaults','read','/Library/Preferences/com.apple.SoftwareUpdate',key])
print(json.dumps(r))
'''


def compare(platform, refs):
    data = json.loads((lab.WORK / (platform + '-native.json')).read_text())
    obs = {o['checkId']: o.get('evidence') for o in data['batch']['observations']}
    cases = []

    def check(identifier, source, passed, note=None):
        cases.append({'checkId': identifier, 'source': source, 'passed': bool(passed), 'note': note})

    def equal(identifier, source, actual):
        check(identifier, source, obs[identifier] == actual)

    def value(name):
        if not refs[name]['ok']: raise ValueError('Reference unavailable: ' + name)
        return refs[name].get('value', refs[name].get('text'))

    def instant(s): return datetime.datetime.fromisoformat(s.replace('Z', '+00:00'))
    if platform == 'windows':
        d = value('disk'); e = obs['WIN-001']
        check('WIN-001', 'Win32_LogicalDisk', e['totalBytes'] == d['Size'] and abs(e['freeBytes'] - d['FreeSpace']) < 128*1024**2, 'Free space tolerance 128 MiB; different capture times')
        b = value('bitlocker'); e = obs['WIN-002']
        check('WIN-002', 'Get-BitLockerVolume', e['encryptionPercentage'] == b['EncryptionPercentage'] and
              e['volumeStatus'] == {0:'fully_decrypted',1:'fully_encrypted',2:'encryption_in_progress',3:'decryption_in_progress',4:'encryption_paused',5:'decryption_paused'}.get(b['VolumeStatus']) and
              e['protectionStatus'] == {0:'off',1:'on',2:'unknown'}.get(b['ProtectionStatus']))
        d = value('defender'); check('WIN-003','Get-MpComputerStatus',obs['WIN-003']['defender']['realTimeProtectionEnabled'] == d['RealTimeProtectionEnabled'])
        # PowerShell serializes DateTime using /Date(...)/; the boolean hardening fact is independently compared below.
        f = {p['Name'].lower():p['Enabled'] for p in value('firewall')}
        equal('WIN-005','Get-NetFirewallProfile',{**{n+'Enabled':bool(f[n]) for n in ['domain','private','public']},'firewallProducts':[]})
        check('WIN-007','Win32_OperatingSystem',abs((instant(obs['WIN-007']['lastBootAt'])-instant(value('boot'))).total_seconds())<1)
        if refs['secureboot']['ok']: check('WIN-009','Confirm-SecureBootUEFI',obs['WIN-009']['enabled'] == value('secureboot'))
        else: check('WIN-009','Confirm-SecureBootUEFI',obs['WIN-009']['platform']=='legacy_bios' and obs['WIN-009']['enabled'] is False,'Cmdlet unsupported on legacy BIOS; checked declared legacy case')
        o = value('os'); e = obs['WIN-011']
        check('WIN-011','CurrentVersion registry',e['editionId']==o['EditionID'] and e['displayVersion']==o['DisplayVersion'] and e['build']==int(o['CurrentBuildNumber']) and e['ubr']==o['UBR'])
        t = value('tpm'); e = obs['WIN-012']
        check('WIN-012','Get-Tpm',e['present']==t['TpmPresent'] and e['enabled']==t['TpmEnabled'] and e['activated']==t['TpmActivated'])
        e = obs['WIN-013']; enabled = value('rdp')['fDenyTSConnections']==0
        check('WIN-013','Terminal Server registry',e['rdpEnabled']==enabled and e['nlaRequired']==(bool(value('nla')) if enabled else None))
        check('WIN-014','Get-SmbServerConfiguration',obs['WIN-014']['smb1ServerEnabled']==value('smb')['EnableSMB1Protocol'])
        check('WIN-017','Get-MpComputerStatus',obs['WIN-017']['tamperProtected']==d['IsTamperProtected'],'Tamper protection field only')
        l = value('login');e = obs['WIN-018']
        check('WIN-018','Policies System registry',e['uacEnabled']==bool(l['EnableLUA']) and e['inactivitySeconds']==l.get('InactivityTimeoutSecs'),'Registry fields only; password/audit policies covered by invariant tests')
        accounts = sorted(({'sid':a['SID'],'disabled':a['Disabled'],'passwordRequired':a['PasswordRequired'],'passwordExpires':a['PasswordExpires']} for a in value('accounts')),key=lambda a:a['sid'])
        check('WIN-020','Win32_UserAccount',sorted(obs['WIN-020']['accounts'],key=lambda a:a['sid'])==accounts and obs['WIN-020']['complete'])
        g = value('guard'); running = g['SecurityServicesRunning']
        equal('WIN-022','Win32_DeviceGuard',{'vbsRunning':g['VirtualizationBasedSecurityStatus']==2,'credentialGuardRunning':1 in running,'hvciRunning':2 in running})
        serviceRows = value('services'); serviceRows = [serviceRows] if isinstance(serviceRows,dict) else serviceRows or []
        services = {s['Name']:s for s in serviceRows}; e = obs['WIN-023']
        good = e['smb1ClientEnabled'] == (value('client') != 4)
        for s in e['services']:
            r=services.get(s['name']);good &= s['installed']==(r is not None) and s['running']==(r['State']=='Running' if r else None)
        check('WIN-023','Win32_Service and mrxsmb10 registry',good)
    else:
        d=refs['disk'];e=obs['MAC-001'];check('MAC-001','statvfs',e['totalBytes']==d['total'] and abs(e['freeBytes']-d['free'])<128*1024**2,'Free space tolerance 128 MiB')
        for id_,name,on,off in [('MAC-002','filevault','FileVault is On.','FileVault is Off.'),('MAC-003','firewall','Firewall is enabled. (State = 1)','Firewall is disabled. (State = 0)'),('MAC-004','gatekeeper','assessments enabled','assessments disabled'),('MAC-005','sip','System Integrity Protection status: enabled.','System Integrity Protection status: disabled.')]:
            text=value(name);check(id_,name,text in [on,off] and obs[id_]['enabled']==(text==on),'Same read-only OS source; separate parser')
        mapping={'automaticCheckEnabled':'AutomaticCheckEnabled','automaticDownloadEnabled':'AutomaticDownload','criticalUpdateInstallEnabled':'CriticalUpdateInstall'}
        e={field:(refs[key]['text']=='1' if refs[key]['ok'] and refs[key]['text'] in ['0','1'] else None) for field,key in mapping.items()}
        equal('MAC-006','SoftwareUpdate preferences',e)
        count=len(set(value('admins').split(':',1)[1].split()));equal('MAC-007','Directory Services direct membership',{'count':count,'membershipScope':'direct_members'})
        equal('MAC-008','sw_vers and uname',{'productVersion':value('version'),'buildVersion':value('build'),'architecture':{'arm64':'arm64','x86_64':'x64'}[value('architecture')]})
    result={'passed':all(c['passed'] for c in cases),'compared':len(cases),'failed':sum(not c['passed'] for c in cases),'cases':cases,'readOnly':True,'independentHardwareProof':False}
    lab.save(platform+'-reference-comparison',result)
    print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077)
    windows=json.loads(lab.ps(WINDOWS,'windows-os-references').decode('utf-8-sig'))
    macos=json.loads(lab.mac(MACOS,'macos-os-references'))
    compare('windows',windows);compare('macos',macos)
