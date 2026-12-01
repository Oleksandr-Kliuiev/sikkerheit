"""Preserve the current image and agent ingress in the existing company cutoff."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re

IMAGE = 'sha256:289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412'
DOMAIN = 'agent.sikkerheit.vardahei.tech'
OVERLAYS = ['/srv/sikkerheit-test-artifacts/macos-v2-20261024/compose.image.json',
            '/srv/sikkerheit-test-artifacts/public-agent-20261024/compose.public-agent.json']
OPERATOR = Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation')


def proposal(source, context):
    revised, count = re.subn(r"^IMAGE='sha256:[0-9a-f]{64}'$", "IMAGE='" + IMAGE + "'", source, flags=re.MULTILINE)
    if count != 1 or 'sql=scope_company_sql(sql,ORG)' not in source:
        raise ValueError('Expected single-image company-scoped operator')
    updated = copy.deepcopy(context)
    for key in ('closedCommand', 'scheduledCommand'):
        command = updated[key]
        if command[:2] != ['docker', 'compose'] or any(p in command for p in OVERLAYS):
            raise ValueError('Fresh known compose commands required')
        for path in OVERLAYS:
            command.extend(['--file', path])
    return revised, updated


def config_only(a, b):
    allowed = copy.deepcopy(a)
    allowed['services']['app']['image'] = b['services']['app']['image']
    allowed['services']['app']['environment']['Hosting__AgentHosts__0'] = DOMAIN
    return allowed == b


def prepare(work):
    baseline = json.loads((work / 'company-operator-baseline.json').read_text())
    source, context = proposal(baseline['control'], json.loads(baseline['context']))
    out = work / 'operator-fix'; out.mkdir(mode=0o700)
    for name, text in [('control.baseline.py', baseline['control']), ('context.baseline.json', baseline['context']),
                       ('control.proposed.py', source), ('context.proposed.json', json.dumps(context, indent=2) + '\n')]:
        (out / name).write_text(text)
    compile(source, 'control.proposed.py', 'exec')
    import shutil
    shutil.copyfile(Path(__file__), out / 'public_agent_operator.py')
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir()}
    (out / 'manifest.json').write_text(json.dumps(files, indent=2))
    print(json.dumps({'prepared': True, 'composeCommands': 2, 'deadline': context['stopAt'], 'applied': False}))


def apply():
    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location('frozen_common', here.parent / 'macos_vps_runtime.py')
    common = importlib.util.module_from_spec(spec); spec.loader.exec_module(common); common.HERE = here
    for name, digest in json.loads((here / 'manifest.json').read_text()).items():
        if common.sha(here / name) != digest: raise RuntimeError('Frozen proposal changed')
    if (here / 'applied.json').exists(): raise RuntimeError('Already applied')
    for name in ('control.py', 'context.json'):
        if (OPERATOR / name).read_bytes() != (here / name.replace('.', '.baseline.', 1)).read_bytes():
            raise RuntimeError('Operator changed since baseline')
    before = common.state()
    if before['image'] != IMAGE or before['agentHost'] != DOMAIN: raise RuntimeError('Public ingress baseline required')
    common.save('before', before)
    a = json.loads((here / 'context.baseline.json').read_text())
    b = json.loads((here / 'context.proposed.json').read_text())
    for name in ('closedCommand', 'scheduledCommand'):
        old = json.loads(common.run([*a[name], 'config', '--format', 'json']).stdout)
        new = json.loads(common.run([*b[name], 'config', '--format', 'json']).stdout)
        if not config_only(old, new): raise RuntimeError('Operator compose mutation exceeds image/agent host')
        image = common.inspect(new['services']['app']['image'])
        # docker inspect returns an image object here, not a container object.
        if image['Id'] != IMAGE: raise RuntimeError('Operator would launch an unexpected image')
    timer = ['systemctl', 'show', 'sikkerheit-company-m365-observation-end.timer',
             '--property=ActiveState,NextElapseUSecRealtime']
    timer_before = common.run(timer).stdout
    try:
        for name in ('context.json', 'control.py'):
            common.write_in_place(OPERATOR / name, (here / name.replace('.', '.proposed.', 1)).read_bytes())
        after = common.state(); common.save('after', after)
        if before != after or common.run(timer).stdout != timer_before:
            raise RuntimeError('Running app/company/timer changed')
    except BaseException:
        for name in ('context.json', 'control.py'):
            if (OPERATOR / name).read_bytes() == (here / name.replace('.', '.proposed.', 1)).read_bytes():
                common.write_in_place(OPERATOR / name, (here / name.replace('.', '.baseline.', 1)).read_bytes())
        raise
    proof = {'applied': True, 'composeDryRuns': 2, 'appUnchanged': True, 'deadline': b['stopAt'],
             'timerUnchanged': True, 'companyScopePreserved': True, 'futureImage': IMAGE, 'futureAgentHost': DOMAIN}
    common.save('applied', proof); print(json.dumps(proof))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'apply'])
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()
    prepare(args.work) if args.mode == 'prepare' else apply()
