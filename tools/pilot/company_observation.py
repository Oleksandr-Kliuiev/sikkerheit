"""Control the authorized bounded company observation and classify read-only follow-up snapshots."""
from datetime import datetime,timedelta
from pathlib import Path
import json
import os
import shlex
import subprocess
import sys
import time

from company_deployment import ROOT,SSH,private
from company_observation_expectation import load_expectation, scope_issues

WORK=ROOT/'.dev/company-pilot-four-stage-20261022'
_AUTO=object()


def issues(state, expectation=_AUTO):
    if expectation is _AUTO:expectation=load_expectation()
    now=datetime.fromisoformat(state['capturedAt']);problems=[]
    if state['ready']!=200:problems.append('portal_unready')
    if state['runtime']['jobsEnabled']!='true' or state['runtime']['schedulerEnabled']!='true':problems.append('observation_not_running')
    problems.extend(scope_issues(state, expectation))
    if state['m365DuplicateObservations']:problems.append('duplicate_observations')
    if state['backup'].get('state')!='verified' or now-datetime.fromisoformat(state['backup']['at'])>timedelta(hours=26):problems.append('backup_unhealthy')
    backup_service=state.get('backupService') or {}
    if backup_service.get('ActiveState')=='failed' or (backup_service.get('Result') not in (None,'','success')
            and backup_service.get('ActiveState') not in ('active','activating')):
        problems.append('backup_service_failed')
    if (state.get('storageWatch') or {}).get('healthy') is not True:problems.append('storage_watch_unhealthy')
    if state['runs']:
        last=state['runs'][-1]
        if last['state'] in ('partial','failed'):problems.append('last_collection_'+last['state'])
        if last['state']=='completed' and (not last['usersComplete'] or not last['entraP1']):problems.append('collection_capabilities_changed')
    completed=[r for r in state['runs'] if r['state']=='completed']
    if not completed or now-datetime.fromisoformat(completed[-1]['completedAt'])>timedelta(hours=26):problems.append('collection_stale')
    for job in state['jobs']:
        if job['state']=='failed':problems.append('failed_job_'+job['type'])
        if job['state'] in ('queued','running') and now-datetime.fromisoformat(job['nextAttemptAt'])>timedelta(minutes=40):problems.append('stuck_job_'+job['type'])
    if any(r['state']=='failed' for r in state['reports']):problems.append('report_failed')
    return sorted(set(problems))


def remote(mode,phase):
    if mode=='activate':
        proof=json.loads((WORK/'qualification-passed.json').read_text())
        if proof.get('status')!='passed' or proof.get('unitPassed',0)<62 or proof.get('integrationPassed',0)<44:
            raise ValueError('passing_qualification_required_before_schedule')
    shared=(ROOT/'tools/pilot/restore_fix_remote.py').read_text().split('\ndef deploy(')[0]
    code=shared+'\n'+(ROOT/'tools/pilot/company_observation_scope.py').read_text()+'\n'+(ROOT/'tools/pilot/company_observation_remote.py').read_text()
    if mode=='activate':
        code="import os,pathlib,tempfile; os.umask(0o077); fd,name=tempfile.mkstemp(prefix='sikkerheit-observation-',suffix='.py'); os.close(fd); p=pathlib.Path(name); p.write_text("+repr(code)+"); exec(compile(p.read_text(),str(p),'exec'),{'__file__':str(p),'__name__':'__main__'}); p.unlink()"
    result=subprocess.run([*SSH,'python3 - '+shlex.quote(mode)],input=code.encode(),capture_output=True,timeout=600 if mode=='activate' else 180)
    private(WORK/(phase+'.stdout.private'),result.stdout);private(WORK/(phase+'.stderr.private'),result.stderr)
    if result.returncode:raise ValueError('observation_operation_failed_'+phase)
    value=json.loads(result.stdout);private(WORK/(phase+'.json'),json.dumps(value,indent=2).encode())
    return value


if __name__=='__main__':
    os.umask(0o077);mode=sys.argv[1];phase=sys.argv[2] if len(sys.argv)>2 else mode+'-'+str(time.time_ns())
    value=remote(mode,phase);s=value['state']
    print(json.dumps({'runtime':s['runtime'],'collectionHourLocal':s['collectionHourLocal'],'runs':s['runs'],
        'jobsByState':{k:sum(j['state']==k for j in s['jobs']) for k in ['queued','running','succeeded','failed']},
        'reports':s['reports'],'m365AssessedRows':s['m365AssessedRows'],'duplicates':s['m365DuplicateObservations'],
        'ready':s['ready'],'issues':issues(s),'stopAt':value.get('stopAt'),'cutoff':value.get('cutoff')}))
