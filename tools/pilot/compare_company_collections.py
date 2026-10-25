"""Compare two saved read-only captures; no server, Graph, or database access."""
from collections import Counter
from datetime import datetime
import json
import os
from pathlib import Path

from repeat_company_collection import WORK


def keyed(rows):
    return {row['id']: row for row in rows}


def duplicates(rows, keys):
    return sum(n-1 for n in Counter(tuple(row[k] for k in keys) for row in rows).values() if n>1)


def normalized(value):
    # Graph arrays here are sets of methods/roles/IDs/policies. Ignore their order only.
    if isinstance(value, dict): return {k: normalized(v) for k,v in sorted(value.items())}
    if isinstance(value, list): return sorted((normalized(v) for v in value),key=lambda v:json.dumps(v,sort_keys=True))
    return value


def changed_paths(left, right, prefix=''):
    if left==right: return []
    if isinstance(left,dict) and isinstance(right,dict):
        return [path for k in sorted(set(left)|set(right))
                for path in changed_paths(left.get(k),right.get(k),prefix+'.'+k)]
    return [prefix or '$']


def compare(before, after):
    b,a=before['data'],after['data']; bs,ss=before['snapshot'],after['snapshot']
    first=b['runs'][0]['id'];second=next(r['id'] for r in a['runs'] if r['id']!=first)
    assert len(b['runs'])==1 and len(a['runs'])==2
    assert all(r['state']=='completed' and r['trigger']=='manual' and r['users_complete'] and r['entra_p1'] for r in a['runs'])
    assert a['runs'][0]['capabilities']==a['runs'][1]['capabilities']
    assert all(r['policy_version']==2 for r in a['runs'])
    assert keyed(a['runs'])[first]==b['runs'][0], 'first run mutated'
    assert b['policy']==a['policy'] and b['connection']==a['connection']
    assert bs['database']['policyHash']==ss['database']['policyHash']
    assert bs['database']['organizationHash']==ss['database']['organizationHash']
    for key in ['protectedFileHashes','networks']:
        assert bs[key]==ss[key], 'protected state changed: '+key
    neighbors=lambda s:{k:v for k,v in s['containers'].items() if k!='/sikkerheit-test-app-1'}
    assert neighbors(bs)==neighbors(ss), 'neighbor changed'
    assert ss['app']==bs['app'], 'closed runtime drift'
    assert ss['health']['status']==ss['ready']['status']==200
    for kind in ['observations','assessments']:
        current=keyed(a[kind])
        assert all(current.get(row['id'])==row for row in b[kind]), 'first history overwritten: '+kind
    old_subjects,new_subjects=keyed(b['subjects']),keyed(a['subjects'])
    assert set(old_subjects)==set(new_subjects), 'subject set changed'
    for id,row in old_subjects.items():
        assert {k:v for k,v in row.items() if k!='last_seen_at'}=={k:v for k,v in new_subjects[id].items() if k!='last_seen_at'}
    obs={run:[r for r in a['observations'] if r['collection_run_id']==run] for run in [first,second]}
    assert all(len(rows)==63 for rows in obs.values())
    assert all(r['collection_status']=='collected' for rows in obs.values() for r in rows)
    index=lambda rows:{(r['subject_id'],r['check_id']):r for r in rows}
    old,new=index(obs[first]),index(obs[second]);assert set(old)==set(new)
    changes=[];raw_changes=[]
    for pair,row in old.items():
        previous,current=row['evidence'],new[pair]['evidence']
        if previous!=current:raw_changes.append(pair)
        if normalized(previous)!=normalized(current):
            changes.append({'subjectId':pair[0],'checkId':pair[1],
                            'paths':changed_paths(normalized(previous),normalized(current))})
    duplicate_counts={
      'subjects':duplicates(a['subjects'],['organization_id','type','key']),
      'observationIds':duplicates(a['observations'],['organization_id','id']),
      'assessmentIds':duplicates(a['assessments'],['organization_id','id']),
      'observationsWithinRun':duplicates([o for o in a['observations'] if o['source']=='graph'],
                                       ['organization_id','collection_run_id','subject_id','check_id']),
      'assessmentPerObservation':duplicates([r for r in a['assessments'] if r['observation_id']],
                                          ['organization_id','observation_id','evaluated_policy_version','rule_version','assessment_scope'])}
    assert not any(duplicate_counts.values()), 'duplicates found'
    assert all(r['assessment_mode']=='informational' and r['result'] is None and r['severity'] is None for r in a['assessments'])
    assert a['findings']==b['findings']==a['findingEvents']==b['findingEvents']==a['reports']==b['reports']==0
    assert not any(j['state'] in ['queued','running'] for j in a['jobs'])
    assert all(j['state']=='succeeded' for j in a['jobs'])
    new_jobs=[j for j in a['jobs'] if j['id'] not in keyed(b['jobs'])]
    assert len(new_jobs)==1 and new_jobs[0]['type']=='m365_collect' and new_jobs[0]['inputId']==second
    assert new_jobs[0]['attempts']==1 and new_jobs[0]['state']=='succeeded'
    assert len([r for r in a['idempotency'] if r['resultId']==second and r['status']==202])==1
    current={}
    for row in sorted(a['assessments'],key=lambda r:(r['evaluated_at'],r['id'])):
        if row['assessment_scope']=='current':current[row['subject_id'],row['check_id']]=row
    assert len(current)==69 and len(a['assessments'])==132
    assert all(r['observation_id'] in {o['id'] for o in obs[second]} for r in current.values() if r['check_id'].startswith('M365-'))
    bases={run:{(r['subject_id'],r['check_id']):r['basis_snapshot'] for r in a['assessments']
                if r['observation_id'] in {o['id'] for o in obs[run]}} for run in [first,second]}
    basis_changes=[{'subjectId':p[0],'checkId':p[1]} for p in bases[first]
                   if {k:v for k,v in bases[first][p].items() if k!='observedAt'}!=
                      {k:v for k,v in bases[second][p].items() if k!='observedAt'}]
    return {'status':'passed','runs':[{**{k:r[k] for k in ['id','trigger','state','started_at','completed_at','users_complete','entra_p1','capabilities']},
            'durationSeconds':round((datetime.fromisoformat(r['completed_at'])-datetime.fromisoformat(r['started_at'])).total_seconds(),3)} for r in a['runs']],
      'countsByCheck':{check:{'first':sum(r['check_id']==check for r in obs[first]),'second':sum(r['check_id']==check for r in obs[second])} for check in sorted({r['check_id'] for r in obs[first]})},
      'userSubjects':sum(s['type']=='user' for s in a['subjects']),'subjectsReused':len(a['subjects']),
      'firstHistoryUnchanged':True,'currentRows':len(current),'historyRows':len(a['assessments']),
      'currentM365Rows':sum(r['check_id'].startswith('M365-') for r in current.values()),
      'totalGraphObservations':len(obs[first])+len(obs[second]),'duplicateCounts':duplicate_counts,
      'rawEvidenceChanged':len(raw_changes),'meaningfulEvidenceChanges':changes,'explanationChanges':basis_changes,
      'newJobAttempts':new_jobs[0]['attempts'],'neighborsPreserved':len(neighbors(bs)),
      'policyAndConnectionSettingsUnchanged':True,'protectedFilesAndNetworksUnchanged':True,
      'jobsEnabled':False,'schedulerEnabled':False,'assessedRows':0,'findings':0,'reports':0}


if __name__=='__main__':
    os.umask(0o077)
    before=json.loads((WORK/'before.json').read_text())
    after=json.loads((WORK/'completed.json').read_text())['state']
    result=compare(before,after)
    path=WORK/'comparison.json'
    with path.open('x') as out:json.dump(result,out,indent=2)
    print(json.dumps({k:v for k,v in result.items() if k!='runs'}))
