"""Freeze and upload the approved public agent hostname; never publishes an MSI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[2]
TARGET = '/srv/sikkerheit-test-artifacts/public-agent-20261024'
DOMAIN = 'agent.sikkerheit.vardahei.tech'
IMAGE = 'sha256:289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']
FRAGMENT = '''
# BEGIN SIKKERHEIT PUBLIC AGENT 20261024
agent.sikkerheit.vardahei.tech {
    log_skip
    request_body {
        max_size 1MB
    }
    @agent path_regexp public_agent_api (?i)^/api/v1/agent/
    handle @agent {
        reverse_proxy 172.30.42.3:8080 {
            header_up Host agent.sikkerheit.vardahei.tech
            header_up X-Forwarded-Proto https
            header_up X-Forwarded-For {http.request.remote.host}
            header_up -X-Forwarded-Host
        }
    }
    handle {
        respond 404
    }
}
# END SIKKERHEIT PUBLIC AGENT 20261024
'''


def prepare(work):
    baseline = json.loads((work / 'vps-preflight.json').read_text())
    if baseline['app']['imageId'] != IMAGE or len(baseline['database']['migrations']) != 8:
        raise ValueError('Expected existing candidate05/schema0008')
    if DOMAIN in baseline['caddyfile']:
        raise ValueError('An agent hostname already exists; inspect it first')
    out = work / 'public-ingress'
    out.mkdir(mode=0o700)
    for name in ('agent_public_runtime.py', 'macos_vps_runtime.py'):
        shutil.copyfile(ROOT / 'tools/pilot' / name, out / name)
    (out / 'Caddyfile.baseline').write_text(baseline['caddyfile'])
    (out / 'Caddyfile.fragment').write_text(FRAGMENT)
    (out / 'Caddyfile.proposed').write_text(baseline['caddyfile'] + FRAGMENT)
    overlay = {'services': {'app': {'environment': {'Hosting__AgentHosts__0': DOMAIN}}}}
    (out / 'compose.public-agent.json').write_text(json.dumps(overlay, indent=2) + '\n')
    plan = {'origin': 'https://' + DOMAIN + '/', 'image': IMAGE, 'target': TARGET,
            'appOnlyRestart': True, 'databaseMigrations': False, 'newCredentials': False,
            'files': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir()}}
    (out / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    with tarfile.open(work / 'public-ingress.tar', 'x') as archive:
        for path in sorted(out.iterdir()):
            archive.add(path, arcname=path.name)
    print(json.dumps({'prepared': True, 'origin': plan['origin'], 'applied': False}))


def upload(work):
    command = 'umask 077; test ! -e ' + TARGET + ' && mkdir ' + TARGET + ' && tar -xf - -C ' + TARGET
    result = subprocess.run([*SSH, command], input=(work / 'public-ingress.tar').read_bytes(), capture_output=True, timeout=90)
    (work / 'public-upload.stdout.private').write_bytes(result.stdout)
    (work / 'public-upload.stderr.private').write_bytes(result.stderr)
    if result.returncode:
        raise RuntimeError('Public ingress upload failed; inspect private evidence')
    print(json.dumps({'uploaded': True, 'applied': False}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('mode', choices=['prepare', 'upload'])
    args = parser.parse_args()
    os.umask(0o077)
    {'prepare': prepare, 'upload': upload}[args.mode](args.work.resolve(strict=True))
