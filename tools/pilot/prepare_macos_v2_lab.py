"""Prepare the same approved temporary tailnet ingress for the now-upgraded VPS and ten-check agent lab."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
WORK=ROOT/'.dev/macos-vps-v2-20261024'
PREVIOUS=ROOT/'.dev/macos-vps-20261023/proposal'
TARGET='/srv/sikkerheit-test-artifacts/macos-v2-agent-lab-20261024'
SSH=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','vardahei-vps']


def run(args,phase,timeout=150):
    r=subprocess.run(args,capture_output=True,timeout=timeout)
    (WORK/(phase+'.stdout.private')).write_bytes(r.stdout);(WORK/(phase+'.stderr.private')).write_bytes(r.stderr)
    if r.returncode:raise RuntimeError('Phase failed: '+phase)
    return r.stdout


def prepare():
    spec=importlib.util.spec_from_file_location('v2_preflight',ROOT/'tools/pilot/macos_vps_preflight.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    r=subprocess.run([*SSH,'python3 -'],input=module.REMOTE.encode(),capture_output=True,timeout=150)
    (WORK/'ingress-preflight.stderr.private').write_bytes(r.stderr)
    if r.returncode:raise RuntimeError('Fresh preflight failed')
    base=json.loads(r.stdout);(WORK/'ingress-preflight.json').write_text(json.dumps(base,indent=2)+'\n')
    identity=json.loads((WORK/'image.json').read_text())
    assert base['app']['imageId']==identity['imageId'] and len(base['database']['migrations'])==8
    assert base['app']['environment']['Hosting__AgentHosts__0']=='disabled.invalid'
    assert '# BEGIN SIKKERHEIT MACOS VPS LAB' not in base['caddyfile']
    assert all(c['name']!='/sikkerheit-macos-vps-lab' for c in base['containers'])
    control='/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation/control.py'
    current=run([*SSH,'cat '+shlex.quote(control)],'scope-control').decode()
    assert 'sql=scope_company_sql(sql,ORG)' in current
    out=WORK/'proposal';out.mkdir(mode=0o700)
    fragment=(PREVIOUS/'Caddyfile.fragment').read_text()
    (out/'Caddyfile.baseline').write_text(base['caddyfile']);(out/'Caddyfile.fragment').write_text(fragment)
    (out/'Caddyfile.proposed').write_text(base['caddyfile'].rstrip()+'\n'+fragment)
    for name in ['compose.agent-host.json','compose.vpn.json','monitor.baseline.sql','monitor.proposed.sql']:
        (out/name).write_bytes((PREVIOUS/name).read_bytes())
    (out/'control.baseline.py').write_text(current);(out/'control.proposed.py').write_text(current)
    plan=json.loads((PREVIOUS/'plan.json').read_text());plan.update(target=TARGET,backendImageUnchanged=identity['imageId'],configurationVersion=2,
        checkIds=['MAC-%03d'%n for n in range(1,11)],persistentOperatorFix='Existing scoped monitor preserved byte-for-byte')
    plan['files']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir()}
    (out/'plan.json').write_text(json.dumps(plan,indent=2)+'\n')
    runtime=(ROOT/'tools/pilot/macos_vps_runtime.py').read_text().replace('/srv/sikkerheit-test-artifacts/macos-agent-vps-20261024',TARGET)
    suffix='-retry02' if TARGET.endswith('-retry02') else ''
    runtime=runtime.replace('sikkerheit-macos-vps-expire','sikkerheit-macos-v2-expire'+suffix)
    (WORK/'v2-runtime.py').write_text(runtime)
    print(json.dumps({'prepared':True,'image':identity['imageId'],'protocol':2,'nativeChecks':10,'nodeName':plan['nodeName']}))


def upload():
    run([*SSH,'umask 077; mkdir '+TARGET],'ingress-create')
    files=[str(p) for p in (WORK/'proposal').iterdir() if p.is_file()]
    run(['scp','-q',*files,'vardahei-vps:'+TARGET+'/'],'ingress-upload')
    run(['scp','-q',str(WORK/'v2-runtime.py'),'vardahei-vps:'+TARGET+'/runtime.py'],'ingress-runtime-upload')
    print('Temporary ingress artifacts uploaded; not yet applied.')


def remote(mode):
    value=json.loads(run([*SSH,'python3 -I '+TARGET+'/runtime.py '+mode],'ingress-'+mode,timeout=360))
    (WORK/('ingress-'+mode+'.json')).write_text(json.dumps(value,indent=2)+'\n');print(json.dumps(value))


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode');p.add_argument('--work',type=Path,default=WORK);p.add_argument('--target',default=TARGET)
    args=p.parse_args();WORK=args.work.resolve(strict=True);TARGET=args.target;mode=args.mode
    if WORK.parent!=ROOT/'.dev' or not WORK.name.startswith('macos-vps-v2-'):raise ValueError('Private v2 workspace required')
    if TARGET not in ['/srv/sikkerheit-test-artifacts/macos-v2-agent-lab-20261024','/srv/sikkerheit-test-artifacts/macos-v2-agent-lab-20261024-retry02']:
        raise ValueError('Unexpected artifact target')
    os.umask(0o077)
    if mode=='prepare':prepare()
    elif mode=='upload':upload()
    elif mode in ['apply','status','auth','serve','close']:remote(mode)
    else:raise ValueError('Unknown mode')
