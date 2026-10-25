"""Prepare a bounded Windows-only ingress to the existing VPS; apply only after approval."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess

ROOT = Path(__file__).resolve().parents[2]
NODE = 'sikkerheit-vps-win-lab-20261024'
DOMAIN = NODE + '.tail12766b.ts.net'
TARGET = '/srv/sikkerheit-test-artifacts/windows-agent-vps-v2-20261024'
IMAGE = 'sha256:289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412'
VPN = 'sikkerheit-windows-vps-lab'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']


def command(work, args, label, timeout=150):
    result = subprocess.run(args, capture_output=True, timeout=timeout)
    for suffix, data in [('stdout.private', result.stdout), ('stderr.private', result.stderr)]:
        (work / (label + '.' + suffix)).write_bytes(data)
    if result.returncode:
        raise RuntimeError('VPS ingress phase failed: ' + label)
    return result.stdout


def prepare(work):
    global TARGET
    lab = json.loads((work / 'lab.json').read_text())
    resilience = lab.get('scenario') == 'resilience'
    if resilience:
        TARGET += '-resilience'
    spec = importlib.util.spec_from_file_location('vps_preflight', ROOT / 'tools/pilot/macos_vps_preflight.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = subprocess.run([*SSH, 'python3 -'], input=module.REMOTE.encode(), capture_output=True, timeout=150)
    (work / 'ingress-preflight.stderr.private').write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError('Fresh read-only preflight failed')
    base = json.loads(result.stdout)
    (work / 'ingress-preflight.json').write_text(json.dumps(base, indent=2) + '\n')
    if base['app']['imageId'] != IMAGE or len(base['database']['migrations']) != 8:
        raise ValueError('Expected existing candidate05/schema0008')
    env = base['app']['environment']
    if env['Hosting__AgentHosts__0'] != 'disabled.invalid' or env['Jobs__Enabled'] != 'true' or env['Jobs__SchedulerEnabled'] != 'true':
        raise ValueError('Runtime baseline changed')
    if any(c['name'] in ['/' + VPN, '/sikkerheit-macos-vps-lab'] for c in base['containers']):
        raise ValueError('Existing laboratory ingress refused')
    if 'SIKKERHEIT WINDOWS VPS LAB' in base['caddyfile']:
        raise ValueError('Existing own proxy marker refused')
    control = '/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation/control.py'
    source = command(work, [*SSH, 'cat ' + shlex.quote(control)], 'operator-baseline').decode()
    if 'sql=scope_company_sql(sql,ORG)' not in source:
        raise ValueError('Existing company-scoped operator required')
    out = work / 'proposal'
    out.mkdir(mode=0o700)
    fragment = f'''\n# BEGIN SIKKERHEIT WINDOWS VPS LAB 20261024
http://{DOMAIN}:18081 {{
    bind 127.0.0.1
    @agent path /api/v1/agent/*
    handle @agent {{
        reverse_proxy 172.30.42.3:8080 {{
            header_up Host {DOMAIN}
            header_up X-Forwarded-Proto https
        }}
    }}
    handle {{
        respond 404
    }}
}}
# END SIKKERHEIT WINDOWS VPS LAB 20261024
'''
    (out / 'Caddyfile.baseline').write_text(base['caddyfile'])
    (out / 'Caddyfile.fragment').write_text(fragment)
    (out / 'Caddyfile.proposed').write_text(base['caddyfile'].rstrip() + '\n' + fragment)
    for name in ['control.baseline.py', 'control.proposed.py']:
        (out / name).write_text(source)
    overlay = {'services': {'app': {'environment': {'Hosting__AgentHosts__0': DOMAIN}}}}
    (out / 'compose.agent-host.json').write_text(json.dumps(overlay, indent=2) + '\n')
    previous = ROOT / '.dev/macos-vps-v2-20261024-retry02/proposal/compose.vpn.json'
    vpn = json.loads(previous.read_text())
    vpn['services']['vpn']['container_name'] = VPN
    vpn['services']['vpn']['labels'] = {'sikkerheit.lab': 'windows-vps-20261024'}
    (out / 'compose.vpn.json').write_text(json.dumps(vpn, indent=2) + '\n')
    runtime = (ROOT / 'tools/pilot/macos_vps_runtime.py').read_text()
    replacements = {
        '/srv/sikkerheit-test-artifacts/macos-agent-vps-20261024': TARGET,
        'sikkerheit-macos-vps-lab': VPN,
        'sikkerheit-vps-mac-lab-20261024': NODE,
        'macos-vps-20261024': 'windows-vps-20261024',
        'sikkerheit-macos-vps-expire': 'sikkerheit-windows-vps-expire',
    }
    for old, new in replacements.items():
        if old not in runtime:
            raise ValueError('Runtime template changed: ' + old)
        runtime = runtime.replace(old, new)
    if resilience:
        fragment = fragment.replace('reverse_proxy 172.30.42.3:8080', 'reverse_proxy 172.30.42.1:18082')
        (out / 'Caddyfile.fragment').write_text(fragment)
        (out / 'Caddyfile.proposed').write_text(base['caddyfile'].rstrip() + '\n' + fragment)
        (out / 'windows_vps_fault_proxy.py').write_bytes((ROOT / 'tools/pilot/windows_vps_fault_proxy.py').read_bytes())
        (out / 'owner.txt').write_text(lab['identifier'] + '\n')
        (out / 'fault-control.json').write_text(json.dumps({'identifier': lab['identifier'], 'mode': 'pass'}))
        runtime = runtime.replace('    try:\n        write_in_place(CONTROL,',
            "    try:\n        run(['systemd-run','--unit=sikkerheit-windows-vps-fault','--property=RuntimeMaxSec=2700',"
            "'/usr/bin/python3','-I',str(HERE/'windows_vps_fault_proxy.py'),'--work',str(HERE),'--identifier',"
            + repr(lab['identifier']) + "])\n        write_in_place(CONTROL,")
        runtime = runtime.replace('    preservation_drift=[]',
            "    preservation_drift=[]\n    run(['systemctl','stop','sikkerheit-windows-vps-fault.service'],check=False)")
    compile(runtime, 'windows-vps-runtime.py', 'exec')
    (out / 'runtime.py').write_text(runtime)
    plan = {'kind': 'windows-installed-to-existing-vps-v2', 'target': TARGET,
        'nodeName': NODE, 'origin': 'https://' + DOMAIN + '/', 'backendImageUnchanged': IMAGE,
        'configurationVersion': 2, 'checkIds': ['WIN-%03d' % i for i in range(1, 25)],
        'maximumIngressMinutes': 45, 'companyPolicyAndScheduleUnchanged': True,
        'databaseMigrations': False, 'newProductionDependencies': False,
        'operatorSourcePreserved': True, 'authKey': {'singleUse': True, 'ephemeral': True,
            'reusable': False, 'tags': [], 'expiryDays': 1, 'revokeImmediatelyAfterLogin': True},
        'cleanup': ['revoke lab device/key via authenticated API', 'disable lab organization, retain audit/history',
            'remove own Windows MSI/CNG/DPAPI/state/tasks/staging', 'close own VPN/Caddy/AgentHosts overlay'],
        'requiresNewApproval': ['one single-use ephemeral Tailscale auth key'],
        'files': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir()}}
    (out / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    print(json.dumps({'prepared': True, 'applied': False, 'origin': plan['origin'], 'nativeChecks': 24}))


def upload(work):
    global TARGET
    TARGET = json.loads((work / 'proposal/plan.json').read_text())['target']
    command(work, [*SSH, 'umask 077; mkdir ' + TARGET], 'ingress-create')
    command(work, ['scp', '-q', *[str(p) for p in (work / 'proposal').iterdir()],
        'vardahei-vps:' + TARGET + '/'], 'ingress-upload')
    print('Prepared artifacts uploaded; runtime has not been applied.')


def remote(work, mode):
    global TARGET
    TARGET = json.loads((work / 'proposal/plan.json').read_text())['target']
    value = json.loads(command(work, [*SSH, 'python3 -I ' + TARGET + '/runtime.py ' + mode],
        'ingress-' + mode, timeout=360))
    (work / ('ingress-' + mode + '.json')).write_text(json.dumps(value, indent=2) + '\n')
    print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'upload', 'apply', 'status', 'serve', 'close'])
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve(strict=True)
    if work.parent != ROOT / '.dev' or not work.name.startswith('windows-vps-v2-'):
        raise ValueError('Private Windows VPS workspace required')
    if args.mode == 'prepare':
        prepare(work)
    elif args.mode == 'upload':
        upload(work)
    else:
        remote(work, args.mode)
