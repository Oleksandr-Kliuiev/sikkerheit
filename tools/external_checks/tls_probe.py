"""Qualification-only full TLS scanner through the immutable network-none Unix tunnel."""
import base64
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from containers import bounded
from transport_adapter.protocol import read
from transport_adapter.tls import arguments, normalize
from transport_adapter.certificate_dates import collect
from transport_tunnel.broker import Limits
from transport_tunnel.relay import Relay
from transport_probe import isolation

STAGE = 'input'
TOOL_EXIT = None


def main():
    global STAGE, TOOL_EXIT
    value = read(sys.stdin.buffer.read(65537))
    if not isinstance(value, dict) or set(value) != {'host', 'service', 'hostPort', 'fixtureCa'} \
            or not isinstance(value['host'], str) or type(value['hostPort']) is not int \
            or not 1024 <= value['hostPort'] <= 65535 or not isinstance(value['fixtureCa'], str):
        raise ValueError('invalid_tls_qualification_request')
    STAGE = 'isolation'
    proof = isolation(value['hostPort'])
    ca = base64.b64decode(value['fixtureCa'], validate=True)
    if len(ca) > 16384: raise ValueError('fixture_ca_limit')
    if ca:
        Path('/tmp/fixture-ca.pem').write_bytes(ca); Path('/tmp/fixture-ca.pem').chmod(0o600)
    env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8',
           'LD_LIBRARY_PATH': '/usr/local/lib', 'CA_BUNDLES_PATH': '/opt/sikkerheit-tls/ca-bundle'}
    limits = Limits(duration_seconds=85, connections=256, concurrent=2)
    deadline = time.monotonic() + 85
    with Relay('/broker.sock', limits=limits, port=2200):
        STAGE = 'scan'
        argv = ['bash', '/opt/testssl/testssl.sh', *arguments(value['host'], 2200, value['service'], add_fixture_ca=bool(ca))]
        measured = bounded(['/usr/bin/env', '-i', *(key + '=' + item for key, item in env.items()), *argv],
                           timeout=80, maximum=1048576)
        TOOL_EXIT = measured['code']
        STAGE = 'report'
        raw = Path('/tmp/result.json').read_bytes()
        STAGE = 'staging'
        directories = [p for p in Path('/tmp').glob('testssl.*') if p.is_dir() and not p.is_symlink()]
        if len(directories) != 1: raise ValueError('exact_scanner_staging_required')
        STAGE = 'dates'
        dates = collect(directories[0], deadline)
        STAGE = 'normalize'
        mapping = json.loads(Path('/opt/sikkerheit-tls/cipher-map.json').read_text())['ciphers']
        checks = normalize(raw, value['host'], '127.0.0.1', 2200, measured['code'],
                           certificate_dates=dates, cipher_map=mapping)
    print(json.dumps({'passed': True, 'qualificationOnly': True, 'isolation': proof,
                      'toolExitCode': measured['code'], 'checks': checks,
                      'unsupportedEngineFeatures': ['gost_engine'] if any(
                          row.get('id') == 'engine_problem' for row in json.loads(raw)) else [],
                      'rawReportSha256': __import__('hashlib').sha256(raw).hexdigest(),
                      'certificateDateBindings': len(dates)}))


if __name__ == '__main__':
    try: main()
    except Exception as error:
        detail = str(error) if type(error).__name__ == 'ExecutionFailure' and str(error) in ('timeout', 'output_limit') else None
        print(json.dumps({'error': 'tls_qualification_failed', 'stage': STAGE,
                          'exceptionType': type(error).__name__, 'toolExitCode': TOOL_EXIT, 'detail': detail}), file=sys.stderr)
        raise SystemExit(1)
