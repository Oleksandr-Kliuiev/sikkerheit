"""Bounded controller for the explicitly approved retry, stopping before UI revocation."""
import argparse
import json
import os
from pathlib import Path
import sys
import time

from windows_remote import WindowsRemote
from windows_vps_lab import checkpoint, profile
from windows_vps_proof import verify_backend
from windows_resilience_lab import advance, events
from windows_resilience_proof import receipt_retry

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'pilot'))
from windows_vps_state import capture


def main(work):
    p = profile(work)
    if p.get('scenario') != 'resilience' or not (work / 'retry-approval.json').exists():
        raise ValueError('Explicitly approved resilience retry required')
    until = time.monotonic() + 840
    handled = set()
    phases = {'system_ready': ('start', None), 'first_delivered': ('queue', 'first-vps'),
        'queue_ready': ('crash', 'queued-vps'), 'scm_recovered': ('upgrade', 'scm-vps'),
        'upgraded': ('release', 'upgraded-vps'), 'lost_response': ('resend', 'lost-vps')}
    while time.monotonic() < until:
        point = checkpoint(work)
        phase = point['phase']
        if phase == 'finished':
            raise RuntimeError('Worker finished before qualification; inspect owned result')
        if phase == 'drained':
            capture(work, 'drained-vps')
            proof = json.loads((work / 'drained-vps.json').read_text())
            verify_backend(proof, point, p['organizationId'], 3)
            queue = json.loads((work / 'windows-lost_response.json').read_text())['snapshot']
            value = receipt_retry(events(work), queue, proof, complete=True)
            (work / 'retry-fifo-verified.json').write_text(json.dumps(value, indent=2) + '\n')
            print(json.dumps({'phase': phase, 'scenariosPassed': 3, 'batches': 3, 'observations': 72, 'uiRevocationRequired': True}), flush=True)
            return
        if phase in phases and phase not in handled:
            command, state = phases[phase]
            if state:
                capture(work, state)
            advance(work, command)
            handled.add(phase)
            print(json.dumps({'phase': phase, 'advanced': command}), flush=True)
        time.sleep(3)
    raise RuntimeError('Controller deadline reached; do not extend ingress automatically')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    main(WindowsRemote(args.work).work)
