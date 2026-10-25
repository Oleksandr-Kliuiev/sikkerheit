"""Private staging/checkpoints for the owner-operated mini to real VPS qualification."""
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
WORK=ROOT/'.dev/macos-vps-20261023'
sys.path.insert(0,str(ROOT/'tools/macos'))
import launchd_remote as mini


def stage_directory():return WORK/json.loads((WORK/'lab.json').read_text()).get('stageDirectory','mini-remote-02')


def profile():return json.loads((stage_directory()/'stage.json').read_text())


def checkpoint():
    p=profile()
    text=mini.remote("""
from pathlib import Path
p=Path(data['remote'])/'evidence/checkpoint.json'
try:v=json.loads(p.read_text())
except (FileNotFoundError,PermissionError):v={'phase':'waiting'}
print(json.dumps(v))
""",p)
    v=json.loads(text);(WORK/'mini-checkpoint.json').write_text(json.dumps(v,indent=2)+'\n');return v


def attach():
    p=profile();secrets=WORK/'mini-secrets.json'
    p['configurationVersion']=json.loads((WORK/'lab.json').read_text()).get('configurationVersion',1)
    p['operatorStartRequired']=json.loads((WORK/'lab.json').read_text()).get('operatorStartRequired',False)
    if '/sikkerheit-vps-' not in p['launcher']:raise ValueError('VPS launcher required')
    p['secretsSha256']=hashlib.sha256(secrets.read_bytes()).hexdigest()
    mini.command(['scp',*mini.OPTIONS,str(secrets),mini.HOST+':'+p['remote']+'/secrets.json'])
    result=mini.remote("""
from pathlib import Path
import hashlib,ssl,urllib.request
p=Path(data['remote']);f=p/'secrets.json';assert not f.is_symlink();f.chmod(0o600)
assert hashlib.sha256(f.read_bytes()).hexdigest()==data['secretsSha256']
s=json.loads(f.read_text());assert s['origin']=='https://sikkerheit-vps-mac-lab-20261024.tail12766b.ts.net/'
if not data.get('operatorStartRequired'):
 r=urllib.request.Request(s['origin']+'api/v1/agent/challenges',data=b'{"purpose":"enroll"}',headers={'Content-Type':'application/json'})
 with urllib.request.urlopen(r,context=ssl.create_default_context(),timeout=20) as response:
  assert response.status==201 and 'nonce' in json.load(response)
(p/'profile.json').write_text(json.dumps(data));(p/'profile.json').chmod(0o600)
print(json.dumps({'ordinaryTlsFromMini':not data.get('operatorStartRequired',False),'operatorActivationRequired':data.get('operatorStartRequired',False),'secretShaVerified':True}))
""",p)
    (stage_directory()/'stage.json').write_text(json.dumps(p,indent=2)+'\n');print(result)


def advance(name):
    p=profile();point=checkpoint()
    if name=='start':
        if not p.get('operatorStartRequired') or point.get('phase')!='root_ready' or point['identifier']!=p['identifier']:
            raise ValueError('Owner-operated root standby must precede opening ingress')
        proof=mini.remote("""
import ssl,urllib.request
s=json.loads((__import__('pathlib').Path(data['remote'])/'secrets.json').read_text())
r=urllib.request.Request(s['origin']+'api/v1/agent/challenges',data=b'{"purpose":"enroll"}',headers={'Content-Type':'application/json'})
with urllib.request.urlopen(r,context=ssl.create_default_context(),timeout=25) as response:
 assert response.status==201 and 'nonce' in json.load(response)
p=__import__('pathlib').Path(data['remote'])/'control/start.json';assert not p.exists()
p.write_text(json.dumps({'identifier':data['identifier'],'command':'start'}));p.chmod(0o600)
print(json.dumps({'ordinaryTlsFromMini':True,'commandSent':'start'}))
""",p)
        (WORK/'activation.json').write_text(proof+'\n');print(proof);return
    required='first_delivered' if name=='second' else 'second_delivered'
    if point.get('phase')!=required or point['identifier']!=p['identifier']:raise ValueError('Unexpected checkpoint')
    proof=json.loads((WORK/('first-vps.json' if name=='second' else 'revoked-vps.json')).read_text())
    device=proof['devices'][0]
    if len(proof['devices'])!=1 or device['platform']!='macos' or proof['activeTenantConnections'] or proof['graphObservations']:
        raise ValueError('Unexpected laboratory backend state')
    count=1 if name=='second' else 2;checks=10 if p.get('configurationVersion')==2 else 8
    if len(proof['batches'])!=count or len(proof['observations'])!=checks*count or len(proof['assessments'])!=checks*count:
        raise ValueError('Native batches not independently persisted and assessed')
    if checks==10:
        expected={'MAC-%03d'%n for n in range(1,11)}
        if device['configSchemaVersion']!=2 or set(device.get('supportedCheckIds') or [])!=expected or not device.get('capabilitiesObservedAt'):
            raise ValueError('Persisted protocol v2 capabilities required')
        from collections import Counter
        if Counter(o['checkId'] for o in proof['observations'])!={k:count for k in expected} or any(o['collectionStatus']!='collected' for o in proof['observations']):
            raise ValueError('Ten collected native observations per batch required')
        reference_proof=json.loads((WORK/('reference-first-comparison.json' if name=='second' else 'reference-second-comparison.json')).read_text())
        if not reference_proof['passed']:raise ValueError('OS reference comparison must pass')
    if name=='second':
        digest=hashlib.sha256(device['installationId'].encode()).hexdigest()
        if digest!=point['snapshot']['installationSha256'] or device['lastAcceptedSequence']!=1:raise ValueError('Identity mismatch')
    elif device['status']!='revoked' or any(not k['revokedAt'] for k in proof['keys']):
        raise ValueError('Actual API revocation must precede local signal')
    text=mini.remote("""
from pathlib import Path
p=Path(data['remote']);assert p.name=='SikkerheitLaunchdLab-'+data['identifier']
f=p/'control'/(data['command']+'.json');assert not f.exists()
f.write_text(json.dumps({'identifier':data['identifier'],'command':data['command']}));f.chmod(0o600)
print(json.dumps({'commandSent':data['command']}))
""",{**p,'command':name})
    print(text)


def references(phase):
    if phase not in ['first','second']:raise ValueError('Known scan phase required')
    p=profile()
    raw=mini.remote("from pathlib import Path;p=Path(data['remote'])/'evidence'/('reference-'+data['phase']+'.json');print(p.read_text())",{**p,'phase':phase})
    refs=json.loads(raw);(WORK/('reference-'+phase+'.json')).write_text(raw+'\n')
    import importlib.util
    spec=importlib.util.spec_from_file_location('vps_reference',ROOT/'tools/macos/vps_collector_reference.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    expected=module.expected(refs);backend=json.loads((WORK/(phase+'-vps.json')).read_text())
    comparisons=[]
    for check_id,fields in expected.items():
        observations=sorted((o for o in backend['observations'] if o['checkId']==check_id),key=lambda o:o['observedAt'])
        actual=observations[-1]['evidence']
        for key,value in fields.items():comparisons.append({'checkId':check_id,'field':key,'passed':key in actual and actual[key]==value})
    value={'passed':all(c['passed'] for c in comparisons),'total':len(comparisons),'checks':comparisons,'rootUid':refs['rootUid'],'consoleUid':refs['consoleUid']}
    (WORK/('reference-'+phase+'-comparison.json')).write_text(json.dumps(value,indent=2)+'\n');print(json.dumps(value))
    if not value['passed']:raise ValueError('Saved VPS evidence does not match OS reference')


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode');p.add_argument('--work',type=Path,default=WORK)
    args=p.parse_args();WORK=args.work.resolve(strict=True);mode=args.mode
    if WORK.parent!=ROOT/'.dev' or not WORK.name.startswith('macos-vps'):raise ValueError('Private lab workspace required')
    os.umask(0o077)
    if mode=='attach':attach()
    elif mode=='checkpoint':print(json.dumps(checkpoint()))
    elif mode in ['start','second','revoke']:advance(mode)
    elif mode in ['reference-first','reference-second']:references(mode.removeprefix('reference-'))
    else:raise ValueError('Unknown mode')
