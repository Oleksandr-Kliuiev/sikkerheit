"""One separately approved ephemeral key: FIFO -> SSH stdin -> owned Tailscale tmpfs."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
VPN = 'sikkerheit-windows-vps-lab'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps']


def main(work):
    result = subprocess.run([*SSH, 'docker inspect ' + VPN], capture_output=True, timeout=20, check=True)
    container = json.loads(result.stdout)[0]
    if container['Config']['Labels'].get('sikkerheit.lab') != 'windows-vps-20261024':
        raise ValueError('Own Windows laboratory container required')
    if '/var/run/tailscale' not in container['HostConfig']['Tmpfs']:
        raise ValueError('Memory-only key destination required')
    pipe = work / 'tailscale-auth.pipe'
    os.mkfifo(pipe, 0o600)
    script = '''set -eu
umask 077
lab_key_file=/var/run/tailscale/windows-vps-v2-auth.key
test ! -e "$lab_key_file"
trap 'rm -f "$lab_key_file"' EXIT
cat > "$lab_key_file"
tailscale up --auth-key="file:$lab_key_file" --hostname=sikkerheit-vps-win-lab-20261024 --accept-dns=false --accept-routes=false --ssh=false --timeout=30s
'''
    try:
        fd = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)
        os.set_blocking(fd, True)
        (work / 'key-pipe-ready.json').write_text(json.dumps({'ready': True, 'pipe': str(pipe)}))
        with os.fdopen(fd, 'rb') as stream:
            until = time.monotonic() + 180
            while not (work / 'key-pipe-writing.json').exists():
                if time.monotonic() > until:
                    raise RuntimeError('Key producer timed out')
                time.sleep(0.2)
            result = subprocess.run([*SSH, 'docker exec -i ' + VPN + ' /bin/sh -c ' + shlex.quote(script)],
                stdin=stream, capture_output=True, timeout=60)
        (work / 'key-login.stdout.private').write_bytes(result.stdout)
        (work / 'key-login.stderr.private').write_bytes(result.stderr)
        if result.returncode:
            raise RuntimeError('Tailscale login failed; private output retained')
        proof = {'passed': True, 'singleUse': True, 'ephemeral': True, 'secretOnPersistentDisk': False}
        (work / 'key-login.json').write_text(json.dumps(proof, indent=2) + '\n')
        print(json.dumps(proof))
    finally:
        pipe.unlink(missing_ok=True)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve(strict=True)
    if work.parent != ROOT / '.dev' or not work.name.startswith('windows-vps-v2-'):
        raise ValueError('Private Windows workspace required')
    main(work)
