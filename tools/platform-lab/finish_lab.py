"""Collect private evidence and remove only completed, explicitly identified temporary platform labs."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import zipfile
import orchestrate as lab


def extract(blob, target, windows):
    target.mkdir(mode=0o700)
    if windows:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for member in archive.infolist():
                path=Path(member.filename.replace('\\','/'))
                if path.is_absolute() or '..' in path.parts or member.file_size>16*1024**2: raise ValueError('Unsafe evidence archive')
                if member.is_dir(): continue
                output=target/path;output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(archive.read(member))
    else:
        with tarfile.open(fileobj=io.BytesIO(blob),mode='r:gz') as archive:
            if any(not m.isfile() or Path(m.name).is_absolute() or '..' in Path(m.name).parts or m.size>16*1024**2 for m in archive): raise ValueError('Unsafe evidence archive')
            archive.extractall(target,filter='data')


def collect():
    p=lab.profile();root=p['windowsRoot'];ident=p['identifier']
    evidence=lab.WORK/'evidence'
    if evidence.exists() and any(evidence.iterdir()): raise ValueError('New evidence required')
    evidence.mkdir(mode=0o700,exist_ok=True)
    code="$r='"+root+"';$owner=Get-Content ($r+'\\lab-owner.json') -Raw|ConvertFrom-Json;if($owner.identifier -ne '"+ident+"'){throw 'Owner mismatch'};"
    code+="$name='Sikkerheit-Tailscale-Lab-"+ident+"';$t=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue;if($t -and $t.State -eq 'Running'){throw 'Lab still running'};"
    code+="$owned=@(Get-CimInstance Win32_Process|Where-Object {$_.CommandLine -and $_.CommandLine.Contains($r) -and $_.Name -in @('dotnet.exe','Sikkerheit.NativeProbe.exe')});if($owned.Count){throw 'Owned process still running'};"
    code+="if($t){Unregister-ScheduledTask -TaskName $name -Confirm:$false};. ($r+'\\Baseline.ps1');Get-TailscaleLabBaseline|ConvertTo-Json -Depth 12|Set-Content ($r+'\\after.json') -Encoding UTF8;"
    code+="$files=@(($r+'\\run'),($r+'\\lab-owner.json'),($r+'\\before.json'),($r+'\\after.json'));foreach($name in @('worker-result.json','worker.private.log')){if(Test-Path ($r+'\\'+$name)){$files+=($r+'\\'+$name)}};Compress-Archive -Path $files -DestinationPath ($r+'\\evidence.zip');@{sha256=(Get-FileHash ($r+'\\evidence.zip')).Hash.ToLowerInvariant();ownedProcessesRemaining=0;taskRemoved=$true}|ConvertTo-Json"
    win=json.loads(lab.ps(code,'windows-evidence-pack').decode('utf-8-sig'))
    destination=evidence/'windows.zip'
    lab.command(['scp',*lab.OPTIONS,'windows-tailscale:'+root.replace('\\','/')+'/evidence.zip',str(destination)],'windows-evidence-download',timeout=180)
    if hashlib.sha256(destination.read_bytes()).hexdigest()!=win['sha256']:raise ValueError('Windows evidence checksum')
    extract(destination.read_bytes(),evidence/'windows',True)
    sys.path.insert(0,str(lab.ROOT/'tools/macos'));from mini_lab import BASELINE
    code='import pathlib,json,os,hashlib,subprocess,tarfile,io\n'+BASELINE+f'''
root=pathlib.Path({p['macRoot']!r});owner=json.loads((root/'lab-owner.json').read_text())
if owner['identifier']!={ident!r}:raise ValueError('Owner mismatch')
for marker in [root/'worker-pid.json',root/'run/resource-started.json']:
 if marker.exists():
  pid=json.loads(marker.read_text())['pid'];probe=subprocess.run(['/bin/ps','-p',str(pid),'-o','command='],capture_output=True)
  if str(root) in probe.stdout.decode():raise ValueError('Owned process still running')
(root/'after.json').write_text(json.dumps(baseline(),indent=2))
paths=[root/'lab-owner.json',root/'before.json',root/'after.json']
paths.extend(p for p in (root/'run').rglob('*') if p.is_file())
paths.extend(p for p in root.iterdir() if p.is_file() and (p.name.startswith('worker') or p.name=='launcher.private.log') and p.suffix!='.py')
out=root/'evidence.tar.gz'
with tarfile.open(out,'w:gz') as archive:
 for path in paths:
  if path.is_symlink():raise ValueError('Evidence symlink')
  archive.add(path,arcname=path.relative_to(root),recursive=False)
print(json.dumps({{'sha256':hashlib.sha256(out.read_bytes()).hexdigest(),'ownedProcessesRemaining':0}}))
'''
    mac=json.loads(lab.mac(code,'macos-evidence-pack'))
    destination=evidence/'macos.tar.gz'
    lab.command(['scp',*lab.OPTIONS,'vardahei-mac-mini:'+p['macRoot']+'/evidence.tar.gz',str(destination)],'macos-evidence-download',timeout=180)
    if hashlib.sha256(destination.read_bytes()).hexdigest()!=mac['sha256']:raise ValueError('macOS evidence checksum')
    extract(destination.read_bytes(),evidence/'macos',False)
    drift={}
    for platform in ['windows','macos']:
        before=json.loads((evidence/platform/'before.json').read_text(encoding='utf-8-sig'))
        after=json.loads((evidence/platform/'after.json').read_text(encoding='utf-8-sig'))
        drift[platform]=[key for key in before if key!='launchJobs' and before[key]!=after[key]]
    lab.save('evidence-receipt',{'windows':win,'macos':mac,'baselineChanged':drift,'privateEvidence':True})
    print(json.dumps({'evidenceSaved':True,'baselineChanged':drift,'tasksRemoved':True}))


def cleanup():
    p=lab.profile();receipt=json.loads((lab.WORK/'evidence-receipt.json').read_text());ident=p['identifier'];root=p['windowsRoot']
    if not (lab.WORK/'evidence/windows/before.json').exists() or not (lab.WORK/'evidence/macos/before.json').exists():raise ValueError('Preserved evidence required')
    code="$r='"+root+"';$o=Get-Content ($r+'\\lab-owner.json') -Raw|ConvertFrom-Json;if($o.identifier -ne '"+ident+"'){throw 'Owner mismatch'};"
    code+="if(Get-ScheduledTask -TaskName 'Sikkerheit-Tailscale-Lab-"+ident+"' -ErrorAction SilentlyContinue){throw 'Task remains'};"
    code+="$owned=@(Get-CimInstance Win32_Process|Where-Object {$_.CommandLine -and $_.CommandLine.Contains($r) -and $_.Name -in @('dotnet.exe','Sikkerheit.NativeProbe.exe')});if($owned.Count){throw 'Owned process remains'};Remove-Item -LiteralPath $r -Recurse -Force;@{directoryRemoved=(-not(Test-Path $r));tasksRemaining=0;ownedProcessesRemaining=0}|ConvertTo-Json"
    win=json.loads(lab.ps(code,'windows-cleanup').decode('utf-8-sig'))
    code=f'''
import pathlib,json,subprocess,shutil
root=pathlib.Path({p['macRoot']!r})
if root.is_symlink() or json.loads((root/'lab-owner.json').read_text())['identifier']!={ident!r}:raise ValueError('Owner mismatch')
for marker in [root/'worker-pid.json',root/'run/resource-started.json']:
 if marker.exists():
  pid=json.loads(marker.read_text())['pid'];probe=subprocess.run(['/bin/ps','-p',str(pid),'-o','command='],capture_output=True)
  if str(root) in probe.stdout.decode():raise ValueError('Owned process remains')
shutil.rmtree(root)
print(json.dumps({{'directoryRemoved':not root.exists(),'ownedProcessesRemaining':0}}))
'''
    mac=json.loads(lab.mac(code,'macos-cleanup'))
    lab.save('cleanup',{'windows':win,'macos':mac,'keychainUsed':False,'cngUsed':False,'baselineChanged':receipt['baselineChanged']})
    print(json.dumps({'windows':win,'macos':mac}))


if __name__=='__main__':
    os.umask(0o077);parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['collect','cleanup']);parser.add_argument('--work',type=Path,required=True);args=parser.parse_args()
    lab.WORK=args.work.resolve()
    if not lab.WORK.is_relative_to(lab.ROOT/'.dev/platform-six-20261023'):raise ValueError('Owned workspace required')
    {'collect':collect,'cleanup':cleanup}[args.mode]()
