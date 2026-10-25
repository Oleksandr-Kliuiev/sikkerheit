"""Capture private comparison evidence and dispatch one UI-queued collection, without credentials."""
from pathlib import Path
import json
import os
import shlex
import subprocess
import sys
import time

from company_deployment import SSH, private

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT/'.dev/company-m365-second-collection-20261022'


def remote(mode, phase):
    shared=(ROOT/'tools/pilot/restore_fix_remote.py').read_text().split('\ndef deploy(')[0]
    code=shared+'\n'+(ROOT/'tools/pilot/repeat_collection_remote.py').read_text()
    # A remote copy lets systemd own the worker independently of an SSH/browser session.
    if mode=='launch':
        code="import os,pathlib,tempfile; os.umask(0o077); fd,name=tempfile.mkstemp(prefix='sikkerheit-repeat-dispatch-',suffix='.py'); os.close(fd); p=pathlib.Path(name); p.write_text("+repr(code)+"); exec(compile(p.read_text(),str(p),'exec'),{'__file__':str(p),'__name__':'__main__'}); p.unlink()"
    result=subprocess.run([*SSH,'python3 - '+shlex.quote(mode)],input=code.encode(),capture_output=True,timeout=240)
    private(WORK/(phase+'.stdout.private'),result.stdout)
    private(WORK/(phase+'.stderr.private'),result.stderr)
    if result.returncode: raise ValueError('remote_failed_'+phase)
    value=json.loads(result.stdout)
    private(WORK/(phase+'.json'),json.dumps(value,indent=2).encode())
    return value


if __name__=='__main__':
    os.umask(0o077);WORK.mkdir(mode=0o700,exist_ok=True)
    mode=sys.argv[1];phase=sys.argv[2] if len(sys.argv)>2 else mode+'-'+str(time.time_ns())
    value=remote(mode,phase)
    if mode=='launch': print(json.dumps(value))
    else:
        state=value.get('state',value)
        print(json.dumps({'unit':value.get('unit'),'app':state['snapshot']['app'],
          'counts':{key:len(state['data'][key]) for key in ['runs','subjects','observations','assessments','jobs']},
          'runs':[{k:r[k] for k in ['id','state','trigger','started_at','completed_at']} for r in state['data']['runs']]}))
