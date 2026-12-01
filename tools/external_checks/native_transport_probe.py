"""Run an exact rootless qualification image through a private immutable-destination broker."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import threading
import time

from containers import docker
from transport_container import execute
from transport_fixtures import Echo
from transport_tunnel.broker import Broker, Endpoint, Limits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('echo', 'budget', 'revoke', 'deadline', 'byte', 'ssh'), required=True)
    parser.add_argument('--port', type=int)
    parser.add_argument('--image', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if os.getuid() != 60050 or not re.fullmatch(r'sha256:[0-9a-f]{64}', args.image) \
            or (args.mode == 'ssh') != bool(args.port): raise ValueError('owned_lab_required')
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    peer = None if args.mode == 'ssh' else Echo(timeout=10)
    canary = Echo(b'wrong destination') if args.mode == 'echo' else None
    port = args.port if peer is None else peer.port
    endpoint = Endpoint('127.0.0.1', port, qualification_loopback=True)
    allowed = threading.Event(); allowed.set()
    reservations = []
    def reserve():
        reservations.append(True)
        return True
    # Expire before the container relay's three-second idle timer; measure the broker deadline itself.
    settings = {'duration_seconds': 2, 'idle_seconds': 5} if args.mode == 'deadline' else {}
    if args.mode == 'budget': settings['connections'] = 1
    if args.mode == 'byte': settings['connection_bytes'] = 4
    limits = Limits(**settings)
    socket_path = args.output / 'b.sock'
    result = None
    watcher = None
    try:
        with Broker(socket_path, endpoint, limits=limits, authorize=allowed.is_set,
                    reserve_connection=reserve, container_socket=True) as broker:
            (args.output / 'ready.json').write_text(json.dumps({'socket': str(socket_path)}) + '\n')
            if args.mode == 'revoke':
                def revoke():
                    until = time.monotonic() + 12
                    while not broker.stopped.is_set() and time.monotonic() < until:
                        if broker.snapshot()['connected']:
                            allowed.clear(); return
                        time.sleep(0.01)
                watcher = threading.Thread(target=revoke, daemon=True); watcher.start()
            payload = f'CONNECT 127.0.0.1:{canary.port} HTTP/1.1\r\n\r\n'.encode() if canary else b'qualification'
            mode = 'wait' if args.mode in ('revoke', 'deadline') else 'echo' if args.mode == 'byte' else args.mode
            request = {'mode': mode, 'hostPort': port, 'payload': '' if args.mode == 'ssh' else base64.b64encode(payload).decode()}
            measured = execute(args.image, socket_path, json.dumps(request).encode())
            value = measured['result']
            until = time.monotonic() + 2
            while broker.snapshot()['active'] and time.monotonic() < until: time.sleep(0.01)
            counts = broker.snapshot()
            if counts['active'] != 0: raise ValueError('tunnel_still_active')
            if args.mode == 'echo':
                if base64.b64decode(value['echo']) != payload or canary.count != 0 or peer.count != 1:
                    raise ValueError('destination_boundary_failed')
            elif args.mode == 'budget':
                if value['replies'] != [base64.b64encode(payload).decode(), ''] \
                        or len(reservations) != 1 or peer.count != 1 or not counts['denied']:
                    raise ValueError('connection_budget_failed')
            elif args.mode == 'byte':
                if value['echo'] or counts['bytes'] > 4 or not counts['errors']:
                    raise ValueError('byte_budget_failed')
            elif args.mode in ('revoke', 'deadline'):
                if value['echo'] or not broker.stopped.is_set() or counts['connected'] != 1:
                    raise ValueError('active_tunnel_not_stopped')
                if args.mode == 'revoke' and allowed.is_set(): raise ValueError('authority_not_revoked')
            if docker(['ps', '-aq', '--filter', 'label=sikkerheit.transport.owned']).strip():
                raise ValueError('owned_transport_container_remaining')
            result = {'passed': True, 'mode': args.mode, 'qualificationOnly': True, 'counts': counts,
                      'reservations': len(reservations), 'container': measured,
                      'canaryConnections': canary.count if canary else None,
                      'productionPersistentAuthorityQualified': False}
    finally:
        allowed.clear()
        if watcher is not None: watcher.join(timeout=2)
        if peer is not None: peer.close()
        if canary is not None: canary.close()
    if socket_path.exists(): raise ValueError('broker_socket_remaining')
    result['ownSocketRemoved'] = True
    (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
