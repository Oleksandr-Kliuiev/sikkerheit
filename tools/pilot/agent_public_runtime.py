"""Apply the approved agent-only public ingress using frozen deployment helpers."""
import copy
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
DOMAIN = 'agent.sikkerheit.vardahei.tech'
TIMER = 'sikkerheit-public-agent-rollback'
spec = importlib.util.spec_from_file_location('frozen_ingress', HERE / 'macos_vps_runtime.py')
common = importlib.util.module_from_spec(spec)
spec.loader.exec_module(common)
common.HERE = HERE


def overlay_only(before, after):
    expected = copy.deepcopy(before)
    expected['services']['app']['environment']['Hosting__AgentHosts__0'] = DOMAIN
    return expected == after


def preserved(before, after):
    for key in ('image', 'jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes', 'company'):
        if before[key] != after[key]:
            raise RuntimeError('Preservation mismatch: ' + key)


def validate_inputs():
    plan = json.loads((HERE / 'plan.json').read_text())
    for name, digest in plan['files'].items():
        if common.sha(HERE / name) != digest:
            raise RuntimeError('Frozen input mismatch: ' + name)
    return plan


def rollback():
    before = json.loads((HERE / 'before.json').read_text())
    now = common.state()
    if now['image'] != before['image']:
        raise RuntimeError('New image present; refusing stale app rollback')
    fragment = (HERE / 'Caddyfile.fragment').read_text()
    current = common.CADDYFILE.read_text()
    if fragment in current:
        if current.count(fragment) != 1:
            raise RuntimeError('Ambiguous public ingress fragment')
        candidate = HERE / 'Caddyfile.rollback'
        candidate.write_text(current.replace(fragment, ''))
        common.caddy_validate(candidate)
        common.write_in_place(common.CADDYFILE, candidate.read_bytes())
        common.reload()
    if now['agentHost'] == DOMAIN:
        cmd = common.command(before['labels'])
        common.run([*cmd, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], timeout=180)
        common.ready()
    common.run(['systemctl', 'stop', TIMER + '.timer'], check=False)
    after = common.state()
    common.save('rollback', after)
    preserved(before, after)
    if after['agentHost'] != 'disabled.invalid':
        raise RuntimeError('Agent hostname rollback incomplete')
    print(json.dumps({'rolledBack': True, 'neighborsPreserved': len(after['neighbors'])}))


def apply():
    plan = validate_inputs()
    if (HERE / 'before.json').exists():
        raise RuntimeError('Attempt already recorded; inspect before repeating')
    before = common.state()
    common.save('before', before)
    if before['image'] != plan['image'] or before['ready'] != 200 or before['agentHost'] != 'disabled.invalid':
        raise RuntimeError('Expected ready candidate05 with disabled agent ingress')
    if before['jobs'] != 'true' or before['scheduler'] != 'true' or before['migrate'] != 'false':
        raise RuntimeError('Runtime switches changed')
    if before['company']['runningJobs']:
        raise RuntimeError('A job is running; leave it untouched')
    if common.CADDYFILE.read_bytes() != (HERE / 'Caddyfile.baseline').read_bytes():
        raise RuntimeError('Caddy baseline changed')
    base = common.command(before['labels'])
    proposed = [*base, '--file', str(HERE / 'compose.public-agent.json')]
    a = json.loads(common.run([*base, 'config', '--format', 'json']).stdout)
    b = json.loads(common.run([*proposed, 'config', '--format', 'json']).stdout)
    if not overlay_only(a, b):
        raise RuntimeError('Compose mutation exceeds the single agent hostname')
    common.caddy_validate(HERE / 'Caddyfile.proposed')
    common.run(['systemd-run', '--unit=' + TIMER, '--on-active=15m', '--timer-property=AccuracySec=1s',
                '/usr/bin/python3', '-I', str(HERE / 'agent_public_runtime.py'), 'rollback'])
    try:
        common.write_in_place(common.CADDYFILE, (HERE / 'Caddyfile.proposed').read_bytes())
        common.reload()
        import fcntl
        with (common.ROOT / '.maintenance.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            common.run([*proposed, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], timeout=180)
        common.ready()
        after = common.state()
        common.save('after', after)
        preserved(before, after)
        if after['agentHost'] != DOMAIN:
            raise RuntimeError('Agent hostname not applied')
        print(json.dumps({'applied': True, 'sameImage': True, 'rollbackArmedMinutes': 15,
                          'neighborsPreserved': len(after['neighbors'])}))
    except BaseException:
        rollback()
        raise


def commit():
    validate_inputs()
    before = json.loads((HERE / 'before.json').read_text())
    after = common.state()
    preserved(before, after)
    if after['ready'] != 200 or after['agentHost'] != DOMAIN:
        raise RuntimeError('Public agent ingress is not ready')
    proof = json.loads((HERE / 'https-proof.json').read_text())
    if proof != {'passed': True, 'domain': DOMAIN, 'windowsDefaultTrust': True, 'agentOnly': True}:
        raise RuntimeError('External HTTPS proof required')
    common.run(['systemctl', 'stop', TIMER + '.timer'])
    common.save('committed', {'origin': 'https://' + DOMAIN + '/', 'preserved': True,
                             'image': after['image'], 'neighbors': len(after['neighbors'])})
    print(json.dumps({'committed': True, 'agentOnly': True, 'sameImage': True}))


if __name__ == '__main__':
    {'apply': apply, 'rollback': rollback, 'commit': commit}[sys.argv[1]]()
