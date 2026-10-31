"""Fixed managed scanner entry point. Only a mounted Host capability can reach the approved service."""
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from containers import bounded
from transport_adapter.protocol import read
from transport_adapter import ssh, tls
from transport_adapter.certificate_dates import collect
from transport_tunnel.broker import Limits
from transport_tunnel.relay import Relay


def request(raw):
    value = read(raw)
    if not isinstance(value, dict) or set(value) != {'schemaVersion', 'adapter', 'host', 'service', 'checks'} \
            or value['schemaVersion'] != 'sikkerheit-transport-worker-v1' \
            or value['adapter'] not in ('ssh-audit', 'testssl') \
            or not isinstance(value['checks'], list) or not value['checks'] \
            or len(value['checks']) != len(set(value['checks'])):
        raise ValueError('invalid_transport_input')
    allowed = {'ssh-audit': {'ssh_algorithms'}, 'testssl': {'certificate_chain', 'certificate_hostname',
               'certificate_expiry', 'tls_protocols', 'tls_ciphers'}}[value['adapter']]
    if not set(value['checks']) <= allowed or not isinstance(value['host'], str):
        raise ValueError('invalid_transport_input')
    if value['adapter'] == 'ssh-audit':
        if value['service'] != 'ssh': raise ValueError('invalid_transport_input')
    else:
        tls.arguments(value['host'], 2200, value['service'])
    return value


def run(value):
    if os.getuid() != 65532: raise ValueError('unprivileged_container_required')
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    if int(status['CapEff'].strip(), 16) or status['NoNewPrivs'].strip() != '1' or status['Seccomp'].strip() != '2':
        raise ValueError('kernel_isolation_required')
    adapter = value['adapter']
    deadline = time.monotonic() + (85 if adapter == 'testssl' else 25)
    with Relay('/broker.sock', limits=Limits(duration_seconds=85 if adapter == 'testssl' else 25,
               connections=256 if adapter == 'testssl' else 32, concurrent=2), port=2200):
        if adapter == 'ssh-audit':
            measured = bounded(['python', '-I', '-B', '/opt/sikkerheit-transport/ssh_cli.py',
                                *ssh.arguments('127.0.0.1', 2200)], timeout=20)
            checks = [ssh.normalize(measured['stdout'], '127.0.0.1', 2200, measured['code'])]
            unsupported = []
        else:
            env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8',
                   'LD_LIBRARY_PATH': '/usr/local/lib', 'CA_BUNDLES_PATH': '/opt/sikkerheit-tls/ca-bundle'}
            measured = bounded(['/usr/bin/env', '-i', *(k + '=' + v for k, v in env.items()),
                                'bash', '/opt/testssl/testssl.sh', *tls.arguments(value['host'], 2200, value['service'])],
                               timeout=80, maximum=1048576)
            raw = Path('/tmp/result.json').read_bytes()
            directories = [p for p in Path('/tmp').glob('testssl.*') if p.is_dir() and not p.is_symlink()]
            if len(directories) != 1: raise ValueError('exact_scanner_staging_required')
            dates = collect(directories[0], deadline)
            mapping = json.loads(Path('/opt/sikkerheit-tls/cipher-map.json').read_text())['ciphers']
            checks = tls.normalize(raw, value['host'], '127.0.0.1', 2200, measured['code'],
                                   certificate_dates=dates, cipher_map=mapping)
            unsupported = ['gost_engine'] if any(row.get('id') == 'engine_problem' for row in json.loads(raw)) else []
    return {'schemaVersion': 'sikkerheit-transport-output-v1',
            'checks': [row for row in checks if row['checkId'] in value['checks']],
            'unsupportedCapabilities': unsupported}


if __name__ == '__main__':
    try:
        print(json.dumps(run(request(sys.stdin.buffer.read(65537))), separators=(',', ':')))
    except Exception:
        print('managed_transport_failed', file=sys.stderr)
        raise SystemExit(1)
