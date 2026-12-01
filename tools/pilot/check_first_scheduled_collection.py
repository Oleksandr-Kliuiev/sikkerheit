"""Offline verification of private read-only captures after the first scheduled company collection."""
from datetime import datetime
import json
import os
from pathlib import Path
from zoneinfo import ZoneInfo

from compare_company_collections import keyed, duplicates, normalized, changed_paths
from company_observation import issues

ROOT=Path(__file__).resolve().parents[2]
WORK=ROOT/'.dev/company-m365-first-scheduled-20261022'
BASELINE=ROOT/'.dev/company-pilot-four-stage-20261022/after-schedule.json'
TARGET='01a164cf-9a9a-7e4a-96f0-f74f5cf7858f'


def verify(before,after,runtime):
    b,a=before['data'],after['data'];bs,ss=before['snapshot'],after['snapshot'];state=runtime['state']
    assert not issues(state)
    assert a['policy']==b['policy'] and a['connection']==b['connection']
    assert bs['database']['organizationHash']==ss['database']['organizationHash']
    assert bs['database']['policyHash']==ss['database']['policyHash']
    for field in ['protectedFileHashes','networks','app']:assert bs[field]==ss[field],field
    neighbors=lambda s:{k:v for k,v in s['containers'].items() if k!='/sikkerheit-test-app-1'}
    assert neighbors(bs)==neighbors(ss)
    for kind in ['runs','observations','assessments']:
        existing=keyed(a[kind])
        assert all(existing.get(r['id'])==r for r in b[kind]),'old_history_changed_'+kind
    assert len(b['runs'])==2 and len(a['runs'])==3
    scheduled=[r for r in a['runs'] if r['trigger']=='scheduled']
    assert len(scheduled)==1 and scheduled[0]['id']==TARGET
    run=scheduled[0]
    assert run['state']=='completed' and run['failure_code'] is None and run['users_complete'] and run['entra_p1']
    assert run['policy_version']==2
    assert keyed(state['runs'])[TARGET]['state']=='completed'
    jobs=[j for j in state['jobs'] if j['type']=='m365_collect' and j['periodKey']=='2026-10-22']
    assert len(jobs)==1 and jobs[0]['id']==TARGET and jobs[0]['state']=='succeeded' and jobs[0]['attempts']==1
    assert all(j['state']=='succeeded' for j in a['jobs'])
    subject_map=keyed(a['subjects'])
    assert set(subject_map)==set(keyed(b['subjects']))
    for previous in b['subjects']:
        assert {k:v for k,v in previous.items() if k!='last_seen_at'}=={
            k:v for k,v in subject_map[previous['id']].items() if k!='last_seen_at'}
    per_run={r['id']:[o for o in a['observations'] if o['collection_run_id']==r['id']] for r in a['runs']}
    assert all(len(rows)==63 and all(o['collection_status']=='collected' for o in rows) for rows in per_run.values())
    checks=sorted({o['check_id'] for o in per_run[TARGET]})
    assert checks==['M365-00'+str(i) for i in range(1,7)]
    new={(o['subject_id'],o['check_id']):o for o in per_run[TARGET]}
    changes=[];basis_changes=[]
    for previous_run in b['runs']:
        old={(o['subject_id'],o['check_id']):o for o in per_run[previous_run['id']]}
        assert set(old)==set(new)
        assert previous_run['capabilities']==run['capabilities']
        for pair,previous in old.items():
            if previous['evidence']!=new[pair]['evidence']:
                changes.append({'previousRun':previous_run['id'],'subjectId':pair[0],'checkId':pair[1],
                    'paths':changed_paths(normalized(previous['evidence']),normalized(new[pair]['evidence']))})
    bases={r['observation_id']:r['basis_snapshot'] for r in a['assessments'] if r['check_id'].startswith('M365-')}
    for previous_run in b['runs']:
        for previous in per_run[previous_run['id']]:
            current=new[previous['subject_id'],previous['check_id']]
            without_time=lambda value:{k:v for k,v in value.items() if k!='observedAt'}
            if without_time(bases[previous['id']])!=without_time(bases[current['id']]):
                basis_changes.append({'previousRun':previous_run['id'],'subjectId':previous['subject_id'],'checkId':previous['check_id']})
    duplicate_counts={
      'subjects':duplicates(a['subjects'],['organization_id','type','key']),
      'observationIds':duplicates(a['observations'],['organization_id','id']),
      'assessmentIds':duplicates(a['assessments'],['organization_id','id']),
      'observationsWithinRun':duplicates([o for o in a['observations'] if o['source']=='graph'],
          ['organization_id','collection_run_id','subject_id','check_id']),
      'assessmentPerObservation':duplicates([r for r in a['assessments'] if r['observation_id']],
          ['organization_id','observation_id','evaluated_policy_version','rule_version','assessment_scope'])}
    assert not any(duplicate_counts.values())
    current={}
    for row in sorted(a['assessments'],key=lambda r:(r['evaluated_at'],r['id'])):
        if row['assessment_scope']=='current':current[row['subject_id'],row['check_id']]=row
    m365=[r for r in current.values() if r['check_id'].startswith('M365-')]
    assert len(current)==69 and len(m365)==63
    assert all(r['observation_id'] in {o['id'] for o in per_run[TARGET]} for r in m365)
    assert all(r['assessment_mode']=='informational' and r['result'] is None and r['severity'] is None
               for r in a['assessments'] if r['check_id'].startswith('M365-'))
    assert a['findings']==a['findingEvents']==a['reports']==0
    zone=ZoneInfo('Europe/Oslo')
    return {'status':'passed','scheduledRunId':TARGET,'state':run['state'],'attempts':jobs[0]['attempts'],
      'startedAtOslo':datetime.fromisoformat(run['started_at']).astimezone(zone).isoformat(),
      'completedAtOslo':datetime.fromisoformat(run['completed_at']).astimezone(zone).isoformat(),
      'durationSeconds':round((datetime.fromisoformat(run['completed_at'])-datetime.fromisoformat(run['started_at'])).total_seconds(),3),
      'userSubjects':sum(s['type']=='user' for s in a['subjects']),'subjectIdsReused':len(a['subjects']),
      'countsByRun':{r['id']:{k:sum(o['check_id']==k for o in per_run[r['id']]) for k in checks} for r in a['runs']},
      'historyRows':len(a['assessments']),'currentRows':len(current),'m365HistoryRows':sum(r['check_id'].startswith('M365-') for r in a['assessments']),
      'm365CurrentRows':len(m365),'oldHistoryRowsPreserved':len(b['assessments']),
      'duplicateCounts':duplicate_counts,'evidenceChanges':changes,'explanationChanges':basis_changes,
      'neighborsPreserved':len(neighbors(ss)),'policyAndConnectionUnchanged':True,'assessmentEnabled':False,
      'schedulerEnabled':ss['app']['schedulerEnabled']=='true','jobsEnabled':ss['app']['jobsEnabled']=='true',
      'runtimeIssues':issues(state),'capturedAt':state['capturedAt']}


if __name__=='__main__':
    os.umask(0o077)
    result=verify(json.loads(BASELINE.read_text()),json.loads((WORK/'snapshot.json').read_text()),
                  json.loads((WORK/'runtime.json').read_text()))
    with (WORK/'comparison.json').open('x') as out:json.dump(result,out,indent=2)
    print(json.dumps({k:v for k,v in result.items() if k not in ['evidenceChanges','explanationChanges']}))
    print(json.dumps({'evidenceChanges':len(result['evidenceChanges']),'explanationChanges':len(result['explanationChanges'])}))
