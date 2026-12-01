"""Run the portable regression suite on the two owned native labs without keys or installed services."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import orchestrate as lab

CLASSES = ['BufferAtomicityTests','BufferTests','EngineFlowTests','EngineHappyPathTests','MacEngineTests',
           'MacCollectorsTests','MacHttpTransportTests','ProtocolTests','StateMachineTests','MappingTests',
           'AgentInvariantTests','CollectorInvariantTests','Smb1ServerReaderTests']


def windows():
    root=lab.profile()['windowsRoot']
    filters=' '.join("-class '*."+name+"'" for name in CLASSES)
    code="$r='"+root+"';& 'C:\\Program Files\\dotnet\\dotnet.exe' ($r+'\\regression-payload\\Sikkerheit.Agent.Tests.dll') -noColor -parallelMode none -maxThreads 1 "+filters+" -result-xml ($r+'\\run\\regression-portable.xml') *> ($r+'\\run\\regression-portable.private.log');$exit=$LASTEXITCODE;[xml]$x=Get-Content ($r+'\\run\\regression-portable.xml');@{exitCode=$exit;total=$x.assemblies.assembly.total;passed=$x.assemblies.assembly.passed;failed=$x.assemblies.assembly.failed;skipped=$x.assemblies.assembly.skipped;account='SSH administrator';keysCreated=$false}|ConvertTo-Json"
    value=json.loads(lab.ps(code,'windows-portable-regression').decode('utf-8-sig'))
    lab.save('windows-portable-regression',value);print(json.dumps(value))


def macos():
    root=lab.profile()['macRoot'];payload=lab.ROOT/'.dev/platform-six-20261023/backend-qualified/native-macos-tests'
    archive=io.BytesIO();expected={}
    with tarfile.open(fileobj=archive,mode='w:gz') as tar:
        for path in payload.rglob('*'):
            if not path.is_file():continue
            if path.is_symlink():raise ValueError('Payload symlink')
            name=path.relative_to(payload).as_posix();expected[name]=hashlib.sha256(path.read_bytes()).hexdigest();tar.add(path,arcname=name,recursive=False)
    blob=archive.getvalue();filters=[x for name in CLASSES for x in ['-class','*.'+name]]
    code=f'''
import pathlib,sys,io,tarfile,json,hashlib,subprocess
root=pathlib.Path({root!r});destination=root/'regression-payload'
if destination.exists():raise ValueError('New payload required')
blob=sys.stdin.buffer.read(32*1024**2+1)
if hashlib.sha256(blob).hexdigest()!={hashlib.sha256(blob).hexdigest()!r}:raise ValueError('Archive hash mismatch')
destination.mkdir(mode=0o700)
with tarfile.open(fileobj=io.BytesIO(blob),mode='r:gz') as archive:
 if any(not m.isfile() or pathlib.Path(m.name).is_absolute() or '..' in pathlib.Path(m.name).parts for m in archive):raise ValueError('Unsafe payload')
 archive.extractall(destination,filter='data')
for name,digest in {expected!r}.items():
 if hashlib.sha256((destination/name).read_bytes()).hexdigest()!=digest:raise ValueError('Payload hash mismatch')
with (root/'run/regression-portable.private.log').open('xb') as log:
 result=subprocess.run(['/Users/vardahei/.dotnet/dotnet',str(destination/'Sikkerheit.Agent.Tests.dll'),'-noColor','-parallelMode','none','-maxThreads','1',*{filters!r},'-result-xml',str(root/'run/regression-portable.xml')],stdout=log,stderr=log,timeout=300)
import xml.etree.ElementTree as E
a=E.parse(root/'run/regression-portable.xml').find('assembly')
print(json.dumps({{'exitCode':result.returncode,**{{k:int(a.get(k)) for k in ['total','passed','failed','skipped']}},'account':'SSH user','keychainUsed':False}}))
'''
    value=json.loads(lab.mac(code,'macos-portable-regression',blob));lab.save('macos-portable-regression',value);print(json.dumps(value))


if __name__=='__main__':
    os.umask(0o077);parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('platform',choices=['windows','macos']);args=parser.parse_args()
    lab.WORK=lab.ROOT/'.dev/platform-six-20261023/resource-qualified'
    {'windows':windows,'macos':macos}[args.platform]()
