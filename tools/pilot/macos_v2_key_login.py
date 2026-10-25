"""One approved single-use Tailscale key: local FIFO -> SSH stdin -> owned container tmpfs; never argv or disk."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

ROOT=Path(__file__).resolve().parents[2]
WORK=ROOT/'.dev/macos-vps-v2-20261024'
SSH=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','vardahei-vps']
VPN='sikkerheit-macos-vps-lab'


def main():
    os.umask(0o077)
    r=subprocess.run([*SSH,'docker inspect '+VPN],capture_output=True,timeout=20,check=True)
    container=json.loads(r.stdout)[0]
    if container['Config']['Labels'].get('sikkerheit.lab')!='macos-vps-20261024':raise ValueError('Own container required')
    if '/var/run/tailscale' not in container['HostConfig']['Tmpfs']:raise ValueError('Memory-only destination required')
    pipe=WORK/'tailscale-auth.pipe';os.mkfifo(pipe,0o600)
    script="""set -eu
umask 077
lab_key_file=/var/run/tailscale/sikkerheit-v2-auth.key
test ! -e "$lab_key_file"
trap 'rm -f "$lab_key_file"' EXIT
cat > "$lab_key_file"
tailscale up --auth-key="file:$lab_key_file" --hostname=sikkerheit-vps-mac-lab-20261024 --accept-dns=false --accept-routes=false --ssh=false --timeout=30s
"""
    try:
        # Nonblocking FIFO reader allows the producer to open it. Switch to blocking once connected.
        fd=os.open(pipe,os.O_RDONLY|os.O_NONBLOCK);os.set_blocking(fd,True)
        ready=WORK/'key-pipe-ready.json';ready.write_text(json.dumps({'ready':True,'pipe':str(pipe)}))
        with os.fdopen(fd,'rb') as stream:
            # A FIFO read before a writer exists yields EOF. Wait for the producer signal first.
            signal=WORK/'key-pipe-writing.json'
            until=time.monotonic()+180
            while not signal.exists():
                if time.monotonic()>until:raise RuntimeError('Key producer timeout')
                time.sleep(0.2)
            r=subprocess.run([*SSH,'docker exec -i '+VPN+' /bin/sh -c '+shlex.quote(script)],stdin=stream,capture_output=True,timeout=60)
        (WORK/'key-login.stdout.private').write_bytes(r.stdout);(WORK/'key-login.stderr.private').write_bytes(r.stderr)
        if r.returncode:raise RuntimeError('Login failed; secret-free private output retained')
        (WORK/'key-login.json').write_text(json.dumps({'passed':True,'singleUse':True,'ephemeral':True,'secretOnPersistentDisk':False}))
        print(json.dumps({'connected':True,'secretOnPersistentDisk':False,'remoteTmpfsKeyRemoved':True}))
    finally:
        pipe.unlink(missing_ok=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,default=WORK)
    args=p.parse_args();WORK=args.work.resolve(strict=True)
    if WORK.parent!=ROOT/'.dev' or not WORK.name.startswith('macos-vps-v2-'):raise ValueError('Private lab workspace required')
    main()
