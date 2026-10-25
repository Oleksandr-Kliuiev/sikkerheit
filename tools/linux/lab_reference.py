"""Independent, read-only reference for the Linux lab. Never emits identities or raw SSH configuration."""
import json
import os
from pathlib import Path
import re
import subprocess


def command(*args):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=15, env={**os.environ, 'LC_ALL': 'C'})
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired): return 127, ''


def reference():
    facts = {}
    st = os.statvfs('/')
    facts['LIN-001'] = {'totalBytes': st.f_blocks * st.f_frsize, 'freeBytes': st.f_bavail * st.f_frsize}
    rc, text = command('/usr/bin/lsblk', '--json', '--paths', '--output', 'NAME,TYPE,FSTYPE,MOUNTPOINTS')
    if rc == 0:
        def walk(items, encrypted=False, technology='none'):
            for item in items:
                crypt = encrypted or item.get('type') == 'crypt' or item.get('fstype') == 'crypto_LUKS'
                tech = 'luks' if item.get('fstype') == 'crypto_LUKS' else ('dm_crypt' if item.get('type') == 'crypt' and technology == 'none' else technology)
                if '/' in (item.get('mountpoints') or []) and item.get('fstype') in ('ext4','ext3','ext2','xfs','btrfs','f2fs','zfs'):
                    return {'enabled': crypt, 'technology': tech, 'coverage': 'root_volume_only'}
                child = walk(item.get('children', []), crypt, tech)
                if child is not None: return child
        facts['LIN-002'] = walk(json.loads(text)['blockdevices'])
    rc, fw = command('/usr/sbin/ufw', 'status'); rc2, firewalld = command('/usr/bin/firewall-cmd', '--state')
    if rc == 0 and re.search(r'^Status: (active|inactive)$', fw, re.M) or rc2 == 0 and firewalld == 'running':
        facts['LIN-003'] = {'ufwEnabled': None if rc else fw.startswith('Status: active'), 'firewalldRunning': True if rc2 == 0 and firewalld == 'running' else None, 'coverage': 'managed_services_only'}
    rc, ssh = command('/usr/sbin/sshd', '-T')
    if rc == 0:
        fields = dict(line.split(None, 1) for line in ssh.splitlines() if line.split()[0] in ('permitrootlogin','passwordauthentication','pubkeyauthentication','permitemptypasswords','maxauthtries'))
        facts['LIN-004'] = {'permitRootLogin': {'without-password':'prohibit-password'}.get(fields['permitrootlogin'],fields['permitrootlogin']), 'passwordAuthentication': fields['passwordauthentication']=='yes', 'publicKeyAuthentication':fields['pubkeyauthentication']=='yes','permitEmptyPasswords':fields['permitemptypasswords']=='yes','maxAuthenticationTries':int(fields['maxauthtries']),'coverage':'global_defaults_only'}
    rc, apt = command('/usr/bin/apt-config','shell','PERIODIC','APT::Periodic::Enable','UPDATE','APT::Periodic::Update-Package-Lists','UPGRADE','APT::Periodic::Unattended-Upgrade')
    _, timer = command('/usr/bin/systemctl','show','apt-daily-upgrade.timer','--property=LoadState,ActiveState,UnitFileState')
    unit = dict(line.split('=',1) for line in timer.splitlines() if '=' in line)
    if rc == 0:
        values = dict(re.findall(r"(?m)^(PERIODIC|UPDATE|UPGRADE)='([0-9]+)'$", apt))
        facts['LIN-005'] = {'periodicEnabled': None if 'PERIODIC' not in values else int(values['PERIODIC'])!=0,'updatePackageListsDays':int(values['UPDATE']) if 'UPDATE' in values else None,'unattendedUpgradeDays':int(values['UPGRADE']) if 'UPGRADE' in values else None,'upgradeTimerActive':unit.get('ActiveState')=='active' if unit.get('LoadState')=='loaded' else None,'upgradeTimerEnabled':unit.get('UnitFileState') in ('enabled','enabled-runtime') if unit.get('LoadState')=='loaded' else None}
    def text(path):
        try: return Path(path).read_text().strip()
        except OSError: return None
    aa = text('/sys/module/apparmor/parameters/enabled'); profiles=text('/sys/kernel/security/apparmor/profiles'); se=text('/sys/fs/selinux/enforce')
    facts['LIN-006']={'apparmorEnabled':None if aa is None else aa=='Y','apparmorEnforcingProfiles':None if profiles is None else sum(line.endswith('(enforce)') for line in profiles.splitlines()),'selinuxMode':{'1':'enforcing','0':'permissive'}.get(se,'unknown')}
    try:
        data=Path('/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c').read_bytes()
        if len(data)==5 and data[4] in (0,1): facts['LIN-007']={'enabled':data[4]==1,'source':'efi_variable'}
    except OSError: pass
    rc, ntp=command('/usr/bin/timedatectl','show','--property=NTPSynchronized','--value')
    if not rc and ntp in ('yes','no'): facts['LIN-008']={'enabled':ntp=='yes','source':'timedatectl_ntp_synchronized'}
    names={'kernelPointerRestriction':'kernel/kptr_restrict','dmesgRestricted':'kernel/dmesg_restrict','ptraceScope':'kernel/yama/ptrace_scope','protectedHardlinks':'fs/protected_hardlinks','protectedSymlinks':'fs/protected_symlinks'}
    facts['LIN-009']={name:int(value) if (value:=text('/proc/sys/'+path)) and value.isdecimal() else None for name,path in names.items()}
    release={}
    for line in (text('/etc/os-release') or '').splitlines():
        k,_,v=line.partition('='); release[k]=v.strip('"\'')
    facts['LIN-010']={'distributionId':release.get('ID'),'versionId':release.get('VERSION_ID'),'kernelRelease':text('/proc/sys/kernel/osrelease'),'architecture':'x64' if os.uname().machine=='x86_64' else 'arm64'}
    members=set(); groups={}
    for group in ('sudo','wheel'):
        rc, entry=command('/usr/bin/getent','group',group);groups[group]=rc==0
        if not rc and len(entry.split(':'))==4: members.update(filter(None,entry.split(':')[3].split(',')))
    facts['LIN-011']={'count':len(members),'membershipScope':'direct_sudo_wheel_members','sudoGroupPresent':groups['sudo'],'wheelGroupPresent':groups['wheel']}
    _, audit=command('/usr/bin/systemctl','show','auditd.service','--property=LoadState,ActiveState,UnitFileState')
    au=dict(line.split('=',1) for line in audit.splitlines() if '=' in line)
    rc,journal=command('/usr/bin/systemd-analyze','cat-config','systemd/journald.conf');storage='auto'
    for line in journal.splitlines():
        if re.match(r'^\s*Storage\s*=',line):storage=line.split('=',1)[1].strip()
    facts['LIN-012']={'auditdRunning':au.get('ActiveState')=='active' if au.get('LoadState')=='loaded' else None,'journalStorage':storage if rc==0 else None,'persistentJournalDirectory':Path('/var/log/journal').is_dir(),'coverage':'service_configuration'}
    return facts


def compare(batch):
    expected=reference(); checks=[]
    for item in batch['observations']:
        name=item['checkId'];target=expected.get(name)
        if item['collectionStatus']!='collected':
            if target is not None: raise RuntimeError('Unexpected unavailable root collector: '+name)
            checks.append({'checkId':name,'status':'unavailable','reasonCode':item.get('reasonCode')}); continue
        actual=item['evidence']
        if target is None: raise RuntimeError('No independent source: '+name)
        for field,value in actual.items():
            if name=='LIN-001' and field=='freeBytes':
                if abs(value-target[field])>1024**3: raise RuntimeError('Free space mismatch')
            elif value!=target.get(field): raise RuntimeError('Linux source mismatch: '+name+'.'+field)
        checks.append({'checkId':name,'status':'compared','fields':len(actual)})
    if len(checks)!=12: raise RuntimeError('Twelve root facts required')
    return checks
