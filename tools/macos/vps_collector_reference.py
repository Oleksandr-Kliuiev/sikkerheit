"""Independent read-only OS references for MAC-009/010 in the installed-agent VPS qualification."""
import os
import plistlib
import re
import subprocess
from datetime import datetime,timezone


def references():
    uid=os.stat('/dev/console').st_uid
    if uid<500:raise ValueError('Interactive console owner required')
    user=['/bin/launchctl','asuser',str(uid),'/usr/bin/sudo','-n','-H','-u','#'+str(uid),'--']
    commands={'lock':user+['/usr/sbin/sysadminctl','-screenLock','status'],
        'screenSaver':user+['/usr/bin/defaults','-currentHost','read','com.apple.screensaver','idleTime'],
        'power':['/usr/bin/pmset','-g','custom'],
        'configuration':['/usr/sbin/pkgutil','--pkg-info-plist','com.apple.pkg.XProtectPlistConfigData'],
        'payload':['/usr/sbin/pkgutil','--pkg-info-plist','com.apple.pkg.XProtectPayloads'],
        **{key:['/usr/bin/defaults','read','/Library/Preferences/com.apple.SoftwareUpdate',key] for key in ['CriticalUpdateInstall','ConfigDataInstall']}}
    result={'consoleUid':uid,'rootUid':os.geteuid()}
    for key,args in commands.items():
        r=subprocess.run(args,capture_output=True,timeout=30,env={**os.environ,'LC_ALL':'C','LANG':'C'})
        result[key]={'exitCode':r.returncode,'stdout':r.stdout.decode(errors='replace').strip(),'stderr':r.stderr.decode(errors='replace').strip()}
    if os.stat('/dev/console').st_uid!=uid:raise ValueError('Console owner changed')
    return result


def expected(refs):
    required,delay=None,None;lock=refs['lock'];text=lock['stdout'] or lock['stderr']
    match=re.search(r'screenLock (is off|delay is (?:immediate|off|[0-9]+ seconds))$',text)
    if lock['exitCode']==0 and match:
        phrase=match.group(1)
        if phrase=='delay is immediate':required,delay=True,0
        elif phrase in ['is off','delay is off']:required=False
        else:required,delay=True,int(phrase.split()[2])
    saver=refs['screenSaver'];idle=int(saver['stdout']) if saver['exitCode']==0 and saver['stdout'].isdigit() else None
    sections=re.split(r'(?m)^\s*(?:Battery|AC|UPS) Power:\s*$',refs['power']['stdout'])[1:]
    values=[re.findall(r'(?m)^\s*displaysleep\s+([0-9]+)\s*$',s) for s in sections]
    complete=refs['power']['exitCode']==0 and bool(sections) and all(len(v)==1 for v in values)
    minutes=[int(v[0]) for v in values] if complete else []
    display=(0 if 0 in minutes else max(minutes)*60) if complete else None
    updates={}
    for prefix in ['configuration','payload']:
        raw=refs[prefix];receipt=plistlib.loads(raw['stdout'].encode()) if raw['exitCode']==0 else {}
        version=receipt.get('pkg-version');stamp=receipt.get('install-time')
        if version is not None and not re.fullmatch(r'[0-9]+(?:\.[0-9]+)*',str(version)):version=None
        updates[prefix+'Version']=version
        updates[prefix+'InstalledAt']=datetime.fromtimestamp(stamp,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ') if isinstance(stamp,int) else None
    flags=[r['stdout']=='1' if r['exitCode']==0 and r['stdout'] in ['0','1'] else None for r in [refs['CriticalUpdateInstall'],refs['ConfigDataInstall']]]
    updates['automaticSecurityUpdatesEnabled']=False if False in flags else True if flags==[True,True] else None
    return {'MAC-009':{'passwordRequired':required,'passwordDelaySeconds':delay,'screenSaverIdleSeconds':idle,
                       'powerProfilesComplete':complete,'maxDisplayIdleSeconds':display},'MAC-010':updates}
