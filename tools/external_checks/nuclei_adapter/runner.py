"""One approved socket capability; no DNS, arbitrary destination or raw scanner output crosses this process."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, '/opt/sikkerheit')
from containers import bounded, ExecutionFailure
from nuclei_adapter.arguments import argv, environment, validate_request
from nuclei_adapter.registry import decode, InvalidNucleiInput, load, regular
from nuclei_adapter.output import normalize
from transport_tunnel.broker import Limits
from transport_tunnel.relay import Relay


def run(request, socket_path='/broker.sock', *, execute=bounded):
    registry = load()
    validate_request(request, registry)
    checks = request['checks']
    # A read-only image is necessary but this also detects a wrong/mutated executable before it is started.
    if hashlib.sha256(regular('/opt/nuclei', 256 * 1024 * 1024)).hexdigest() != registry['engine']['sha256']:
        raise InvalidNucleiInput('nuclei_binary_hash_mismatch')
    limits = Limits(duration_seconds=20, connections=3, concurrent=1, connection_bytes=131072,
                    total_bytes=393216, idle_seconds=4)
    results = []
    with Relay(socket_path, limits=limits) as relay:
        for check in checks:
            # Process receives a fresh small environment. The existing process limiter inherits
            # environment, so invocation uses the fixed env executable with an explicit empty base.
            args = ['env', '-i', *[key + '=' + value for key, value in environment().items()],
                    *argv(registry, check, request['target'], relay.port)]
            try:
                measured = execute(args, timeout=6, maximum=262144)
                results.append(normalize(measured['stdout'], measured['code'], registry, check,
                                         request['target'], relay.port))
            except (ExecutionFailure, InvalidNucleiInput):
                results.append({'checkId': check, 'status': 'error', 'reasonCode': 'tool_error',
                                'facts': None})
    return {'schemaVersion': 'sikkerheit-nuclei-output-v1', 'adapter': 'nuclei',
            'toolVersion': registry['engine']['version'], 'toolSha256': registry['engine']['sha256'],
            'rulesRevision': 'sha256:' + registry['rulesRevision'], 'coverage': 'answered_negative',
            'checks': results}


def main():
    try:
        request = decode(sys.stdin.buffer.read(32769), 32768)
        result = run(request); code = 0
    except Exception:
        # Static errors only: raw scanner JSON, response data and exception strings stay private.
        result = {'schemaVersion': 'sikkerheit-nuclei-output-v1', 'state': 'error', 'reasonCode': 'tool_error'}
        code = 2
    print(json.dumps(result, separators=(',', ':'), allow_nan=False))
    return code


if __name__ == '__main__': raise SystemExit(main())
