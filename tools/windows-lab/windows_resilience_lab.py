"""Advance only this approved resilience worker after independent queue/SCM/backend proofs."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess

from windows_remote import WindowsRemote
from windows_vps_lab import checkpoint, profile
from windows_vps_proof import verify_backend
from windows_resilience_proof import queue_continuity, scm_backlog, receipt_retry

TARGET = '/srv/sikkerheit-test-artifacts/windows-agent-vps-v2-20261024-resilience'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']


def fault(work, mode):
    p = profile(work)
    owner = p.get('faultOwnerIdentifier', p['identifier'])
    if len(owner) != 32 or any(c not in '0123456789abcdef' for c in owner):
        raise ValueError('Owned existing ingress identifier required')
    if mode not in ['pass', 'block_scans', 'drop_once']:
        raise ValueError('Fixed fault mode required')
    script = f'''import json,pathlib
r=pathlib.Path({TARGET!r})
assert (r/'owner.txt').read_text().strip()=={owner!r}
p=r/'fault-control.json';t=r/'fault-control.tmp'
t.write_text(json.dumps({{'identifier':{owner!r},'mode':{mode!r}}}));t.replace(p)
print(json.dumps({{'faultMode':{mode!r}}}))
'''
    run = subprocess.run([*SSH, 'python3 -'], input=script.encode(), capture_output=True, timeout=30, check=True)
    (work / ('fault-mode-' + mode + '.json')).write_bytes(run.stdout)


def events(work):
    run = subprocess.run([*SSH, 'cat ' + shlex.quote(TARGET + '/fault-events.jsonl')], capture_output=True, timeout=30, check=True)
    (work / 'fault-events.jsonl').write_bytes(run.stdout)
    return [json.loads(line) for line in run.stdout.splitlines()]


def advance(work, command):
    p = profile(work)
    point = checkpoint(work)
    expected = {'start': 'system_ready', 'queue': 'first_delivered', 'crash': 'queue_ready',
        'upgrade': 'scm_recovered', 'release': 'upgraded', 'resend': 'lost_response', 'revoke': 'drained'}
    if point['phase'] != expected[command]:
        raise ValueError('Unexpected resilience checkpoint')
    if command == 'start':
        if not json.loads((work / 'ingress-serve.json').read_text())['serveEnabled']:
            raise ValueError('Trusted authenticated ingress required')
    else:
        phase, count = ('revoked-vps', 3) if command == 'revoke' else ('drained-vps', 3) if command == 'resend' else ({'queue':'first-vps','crash':'queued-vps','upgrade':'scm-vps','release':'upgraded-vps'}.get(command,'first-vps'), 1)
        if command == 'resend':
            phase, count = 'lost-vps', 2
        proof = json.loads((work / (phase + '.json')).read_text())
        verify_backend(proof, point, p['organizationId'], count, revoked=command == 'revoke')
        if command == 'queue':
            fault(work, 'block_scans')
            (work / 'enrollment-secret.json').unlink(missing_ok=True)
        if command == 'crash':
            queue_continuity(point['snapshot'], point['snapshot'])
        if command == 'upgrade':
            raw = WindowsRemote(work).ps("Get-Content -LiteralPath '" + p['windowsRoot'] + "\\scm.json' -Raw", 'scm-backlog-proof')
            scm = json.loads(raw)
            (work / 'windows-scm.json').write_text(json.dumps(scm, indent=2))
            value = scm_backlog(scm)
            (work / 'scm-backlog-verified.json').write_text(json.dumps(value, indent=2))
        if command == 'release':
            before = json.loads((work / 'windows-scm_recovered.json').read_text())['snapshot']
            value = queue_continuity(before, point['snapshot'])
            (work / 'upgrade-verified.json').write_text(json.dumps(value, indent=2))
            fault(work, 'drop_once')
        if command == 'resend':
            value = receipt_retry(events(work), point['snapshot'], proof)
            (work / 'lost-verified.json').write_text(json.dumps(value, indent=2))
            fault(work, 'pass')
        if command == 'revoke':
            queue = json.loads((work / 'windows-lost_response.json').read_text())['snapshot']
            value = receipt_retry(events(work), queue, proof, complete=True)
            (work / 'retry-fifo-verified.json').write_text(json.dumps(value, indent=2))
    script = "$r='" + p['windowsRoot'] + "';if((Get-Content ($r+'\\owner.txt') -Raw).Trim() -ne '" + p['identifier'] + "'){throw 'Owner mismatch'};"
    script += "$p=$r+'\\control\\" + command + ".json';if(Test-Path $p){throw 'Already signaled'};"
    script += "@{identifier='" + p['identifier'] + "';command='" + command + "'}|ConvertTo-Json|Set-Content $p -Encoding UTF8;'{\"sent\":true}'"
    print(WindowsRemote(work).ps(script, 'resilience-advance-' + command))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['start', 'queue', 'crash', 'upgrade', 'release', 'resend', 'revoke'])
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    advance(WindowsRemote(args.work).work, args.command)
