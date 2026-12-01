"""Native rootless TLS qualification; only an explicit own-loopback fixture can be selected."""
import argparse
import base64
import json
import os
from pathlib import Path
import time

from containers import docker
from transport_container import execute
from transport_tunnel.broker import Broker, Endpoint, Limits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--service', choices=('tls', 'https', 'smtp_starttls', 'imap_starttls'), required=True)
    parser.add_argument('--fixture-ca', type=Path)
    parser.add_argument('--image', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if os.getuid() != 60050: raise ValueError('owned_native_lab_required')
    args.output.mkdir(mode=0o700, exist_ok=False)
    ca = args.fixture_ca.read_bytes() if args.fixture_ca else b''
    if len(ca) > 16384: raise ValueError('fixture_ca_limit')
    reservations = []
    def reserve(): reservations.append(True); return True
    socket_path = args.output / 'b.sock'
    with Broker(socket_path, Endpoint('127.0.0.1', args.port, qualification_loopback=True),
                limits=Limits(duration_seconds=90, connections=256), authorize=lambda: True,
                reserve_connection=reserve, container_socket=True) as broker:
        def diagnostics(value):
            # Only the isolated worker's minimized stdout/static error; raw scanner files stay inside tmpfs.
            for name in ('stdout', 'stderr'):
                path = args.output / ('container-' + name + '.log'); path.write_bytes(value[name]); path.chmod(0o600)
        request = {'host': 'tls-lab.example', 'service': args.service, 'hostPort': args.port,
                   'fixtureCa': base64.b64encode(ca).decode()}
        (args.output / 'ready.json').write_text(json.dumps({'socket': str(socket_path)}) + '\n')
        measured = execute(args.image, socket_path, json.dumps(request).encode(), timeout=90, diagnostics=diagnostics)
        until = time.monotonic() + 2
        while broker.snapshot()['active'] and time.monotonic() < until: time.sleep(.02)
        if broker.snapshot()['active'] or len(reservations) != broker.snapshot()['attempts']:
            raise ValueError('native_tls_tunnel_remaining')
        result = {'passed': True, 'qualificationOnly': True, 'container': measured,
                  'counts': broker.snapshot(), 'reservations': len(reservations),
                  'persistentAuthorityQualified': False}
    if socket_path.exists() or docker(['ps', '-aq', '--filter', 'label=sikkerheit.transport.owned']).strip():
        raise ValueError('native_tls_cleanup_failed')
    (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__': main()
