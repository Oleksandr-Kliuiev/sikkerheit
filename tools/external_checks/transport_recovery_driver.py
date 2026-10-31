"""Owned UID60050 crash target. Synthetic loopback only; not a managed scanner service."""
import argparse
import base64
import json
import os
from pathlib import Path
import signal
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from transport_container import execute
from transport_fixtures import Echo
from transport_state import TransportState
from transport_tunnel.broker import Broker, Endpoint, Limits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('baseline', 'fault', 'recover'), required=True)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--instance', required=True)
    parser.add_argument('--kind', choices=('ssh', 'tls'), default='ssh')
    args = parser.parse_args()
    if os.getuid() != 60050 or not args.directory.is_dir(): raise ValueError('owned_lab_required')
    def terminate(*_): raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, terminate)
    endpoint = args.directory / 'b.sock'
    with TransportState(args.directory / 'state', endpoint, args.instance, args.image) as owner:
        if args.mode == 'recover':
            print(json.dumps({'passed': True, 'recovered': True, 'oldSocketAbsent': not endpoint.exists()}), flush=True)
            return
        peer = Echo(timeout=10)
        try:
            with Broker(endpoint, Endpoint('127.0.0.1', peer.port, qualification_loopback=True),
                        limits=Limits(), authorize=lambda: True, reserve_connection=lambda: True,
                        container_socket=True, owner=owner):
                (args.directory / ('ready-' + args.instance + '.json')).write_text(json.dumps({'instance': args.instance}))
                payload = b'owned recovery qualification'
                request = {'mode': 'wait' if args.mode == 'fault' else 'echo',
                    'hostPort': peer.port, 'payload': base64.b64encode(payload).decode()}
                if args.kind == 'tls':
                    if args.mode != 'fault': raise ValueError('tls_fault_target_only')
                    request = {'host': 'tls-lab.example', 'hostPort': peer.port, 'service': 'tls', 'fixtureCa': ''}
                value = execute(args.image, endpoint, json.dumps(request).encode(),
                    timeout=105, owner=owner)
                if args.mode != 'baseline' or base64.b64decode(value['result']['echo']) != payload:
                    raise ValueError('fault_ran_to_completion_or_echo_mismatch')
        finally:
            peer.close()
    if endpoint.exists(): raise ValueError('own_socket_remaining')
    result = {'passed': True, 'mode': args.mode, 'qualificationOnly': True, 'container': value,
              'ownSocketRemoved': True, 'productionPersistentAuthorityQualified': False}
    (args.directory / ('result-' + args.instance + '.json')).write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'passed': True, 'mode': args.mode}), flush=True)


if __name__ == '__main__':
    try: main()
    except KeyboardInterrupt: raise SystemExit(0)
