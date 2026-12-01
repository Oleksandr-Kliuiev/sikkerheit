"""Analyze only private evidence from owned labs; never inspect system logs or neighboring projects."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import orchestrate as lab


def argv():
    p=lab.profile();root=p['windowsRoot']
    code="$r='"+root+"';$marker=Get-Content ($r+'\\run\\resource-started.json') -Raw|ConvertFrom-Json;$p=Get-CimInstance Win32_Process -Filter ('ProcessId='+$marker.pid);if(-not $p -or -not $p.CommandLine.Contains($r)){throw 'Owned resource process required'};@{pid=$p.ProcessId;commandLine=$p.CommandLine}|ConvertTo-Json"
    win=json.loads(lab.ps(code,'windows-owned-argv').decode('utf-8-sig'))
    code=f'''
import pathlib,json,subprocess
root=pathlib.Path({p['macRoot']!r});pid=json.loads((root/'run/resource-started.json').read_text())['pid']
r=subprocess.run(['/bin/ps','-p',str(pid),'-o','command='],capture_output=True,check=True)
text=r.stdout.decode().strip()
if str(root) not in text:raise ValueError('Owned resource process required')
print(json.dumps({{'pid':pid,'commandLine':text}}))
'''
    mac=json.loads(lab.mac(code,'macos-owned-argv'))
    lab.save('owned-argv',{'windows':win,'macos':mac});print('Only two owned resource command lines captured privately.')


def analyze():
    evidence=lab.WORK/'evidence';results={}
    patterns=[re.compile(r'-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----'),
              re.compile(r'(?i)Authorization\s*[:=]\s*["\']?Bearer\s+[A-Za-z0-9_.~-]{20,}'),
              re.compile(r'(?i)(?:access_token|client_secret|enrollmentKey|applicationKey)\s*["\']?\s*[:=]\s*["\']?[A-Za-z0-9_./+~-]{24,}')]
    argv_data=json.loads((lab.WORK/'owned-argv.json').read_text())
    for platform in ['windows','macos']:
        folder=evidence/platform;run=folder/'run'
        final=json.loads((run/'resource-result.json').read_text(encoding='utf-8-sig'))
        storage=json.loads((run/'storage.json').read_text(encoding='utf-8-sig'))
        samples=[json.loads(line) for line in (run/'resource-samples.private.jsonl').read_text().splitlines() if line]
        first=[s for s in samples if 120<=s['elapsedSeconds']<=420]
        last=[s for s in samples if s['elapsedSeconds']>=1500]
        def median(rows,key):return statistics.median(s[key] for s in rows)
        memory={key:{'firstMedianMiB':median(first,key)/1024**2,'lastMedianMiB':median(last,key)/1024**2,
                    'deltaMiB':(median(last,key)-median(first,key))/1024**2,'maxMiB':max(s[key] for s in samples)/1024**2}
                for key in ['workingSet','privateBytes']}
        if platform=='macos' and all(s['privateBytes']==0 for s in samples):
            memory['privateBytes']={'available':False,'reason':'Runtime returns zero on this macOS; use workingSet'}
        gaps=[b['elapsedSeconds']-a['elapsedSeconds'] for a,b in zip(samples,samples[1:])]
        native=json.loads((run/'native-latest.json').read_text());initial=json.loads((run/'native.json').read_text())
        file_hashes={};matches=0
        for path in folder.rglob('*'):
            if not path.is_file() or not (path.name.endswith('.log') or path.name.startswith('worker.') and path.suffix=='.private'):continue
            data=path.read_bytes();text=data.decode('utf-8-sig',errors='replace')
            matches+=sum(len(pattern.findall(text)) for pattern in patterns)
            file_hashes[path.relative_to(folder).as_posix()]=hashlib.sha256(data).hexdigest()
        matches+=sum(len(pattern.findall(argv_data[platform]['commandLine'])) for pattern in patterns)
        before=json.loads((folder/'before.json').read_text(encoding='utf-8-sig'));after=json.loads((folder/'after.json').read_text(encoding='utf-8-sig'))
        boot_seconds_unchanged=None
        if platform=='macos':
            def seconds(b):return int(re.search(r'sec = (\d+)',b['boot']['stdout']).group(1))
            boot_seconds_unchanged=seconds(before)==seconds(after)
        results[platform]={'passed':final['passed'] and storage['passed'] and matches==0,
            'resource':final,'memory':memory,'firstWindowSeconds':[120,420],'lastWindowSeconds':[1500,1800],
            'maxSampleGapSeconds':max(gaps),'cpuPercentOfOneCore':100*final['cpuSeconds']/final['actualElapsedSeconds'],
            'threadsFirstLast':[median(first,'threads'),median(last,'threads')],
            'handlesFirstLast':None if platform=='macos' and all(s['handles']==0 for s in samples) else [median(first,'handles'),median(last,'handles')],
            'nativeChecksInitial':len(initial['batch']['observations']),'nativeChecksLast':len(native['batch']['observations']),
            'guardReplacementsLast':native['replacements'],'abandonedLast':native['abandoned'],
            'secretPatternMatches':matches,'auditedLogHashes':file_hashes,'ownedArgvAudited':True,
            'backendCredentialAudit':'separate native security/pipeline tests; exact synthetic credentials',
            'bootSecondsUnchanged':boot_seconds_unchanged,'macChildProcessCpuIncluded':False if platform=='macos' else None,
            'fullAgentLongRunningService':False,'sevenDaySoak':False}
    lab.save('analysis',results)
    print(json.dumps(results))


if __name__=='__main__':
    os.umask(0o077);parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('mode',choices=['argv','analyze']);args=parser.parse_args()
    lab.WORK=lab.ROOT/'.dev/platform-six-20261023/resource-qualified'
    {'argv':argv,'analyze':analyze}[args.mode]()
