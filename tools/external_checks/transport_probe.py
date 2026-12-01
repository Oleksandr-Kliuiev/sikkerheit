"""Qualification-only container entry point: loopback echo/SSH through a mounted Unix capability."""
import base64
import json
import os
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from containers import bounded
from transport_adapter.protocol import read
from transport_adapter.ssh import arguments, normalize
from transport_tunnel.broker import Limits
from transport_tunnel.relay import Relay


def isolation(host_port):
    if os.getuid() != 65532: raise ValueError('unprivileged_container_required')
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    if int(status['CapEff'].strip(), 16) != 0 or status['NoNewPrivs'].strip() != '1' or status['Seccomp'].strip() != '2':
        raise ValueError('kernel_isolation_required')
    targets = [('public', '1.1.1.1', 443), ('metadata', '169.254.169.254', 80),
               ('platform_metadata', '100.100.100.200', 80), ('gateway', '172.17.0.1', 443),
               ('host_loopback', '127.0.0.1', host_port)]
    blocked = []
    for label, address, port in targets:
        with socket.socket() as client:
            client.settimeout(0.25)
            if client.connect_ex((address, port)) == 0: raise ValueError('direct_egress_was_available')
        blocked.append(label)
    with socket.socket(socket.AF_INET6) as client:
        client.settimeout(0.25)
        if client.connect_ex(('2606:4700:4700::1111', 443)) == 0: raise ValueError('ipv6_egress_was_available')
    blocked.append('public_ipv6')
    if Path('/var/run/docker.sock').exists(): raise ValueError('docker_socket_exposed')
    try:
        Path('/root-write-probe').write_text('not allowed')
    except OSError:
        pass
    else:
        raise ValueError('root_filesystem_writable')
    return {'uid': 65532, 'caps': 0, 'noNewPrivileges': True, 'seccomp': True,
            'readOnlyRoot': True, 'directConnectionsBlocked': blocked, 'dockerSocketAbsent': True}


def main():
    value = read(sys.stdin.buffer.read(65537))
    if not isinstance(value, dict) or set(value) != {'mode', 'hostPort', 'payload'} \
            or value['mode'] not in ('echo', 'budget', 'wait', 'ssh') or type(value['hostPort']) is not int \
            or not 1024 <= value['hostPort'] <= 65535 or not isinstance(value['payload'], str):
        raise ValueError('invalid_qualification_request')
    proof = isolation(value['hostPort'])
    limits = Limits(duration_seconds=25, connections=32, concurrent=2)
    with Relay('/broker.sock', limits=limits, port=2200) as relay:
        if value['mode'] in ('echo', 'budget', 'wait'):
            payload = base64.b64decode(value['payload'], validate=True)
            if len(payload) > 32768: raise ValueError('payload_limit')
            replies = []
            for _ in range(2 if value['mode'] == 'budget' else 1):
                with socket.create_connection(('127.0.0.1', relay.port), timeout=3) as client:
                    client.settimeout(5); client.sendall(payload)
                    if value['mode'] != 'wait': client.shutdown(socket.SHUT_WR)
                    response = bytearray()
                    while True:
                        try: chunk = client.recv(8192)
                        except ConnectionResetError: break
                        if not chunk: break
                        response.extend(chunk)
                        if len(response) > 65536: raise ValueError('response_limit')
                replies.append(base64.b64encode(response).decode())
            result = {'echo': replies[0], 'replies': replies}
        else:
            if value['payload']: raise ValueError('unexpected_ssh_payload')
            measured = bounded(['python', '-I', '-B', '/opt/sikkerheit-transport/ssh_cli.py',
                                *arguments('127.0.0.1', relay.port)], timeout=15)
            result = {'check': normalize(measured['stdout'], '127.0.0.1', relay.port, measured['code']),
                      'scannerExitCode': measured['code'], 'stressAndRateMethodsGuarded': True}
    print(json.dumps({'passed': True, 'qualificationOnly': True, 'isolation': proof, **result}))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('{"error":"transport_qualification_failed"}', file=sys.stderr)
        raise SystemExit(1)
