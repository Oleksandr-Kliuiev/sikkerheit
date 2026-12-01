"""Run the real parser corpus in a network-none, non-root container and save exact isolation evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from containers import execute


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    tests = Path(__file__).resolve().parent / 'tests'
    result = execute(args.image, ['-I', '/tests/test_dns_adapter.py'], tests=tests, timeout=60)
    (args.output / 'stdout.log').write_bytes(result.pop('stdout'))
    (args.output / 'stderr.log').write_bytes(result.pop('stderr'))
    if result['imageEntrypoint'] != ['timeout', '--signal=KILL', '20s', 'python', '-I', '/opt/sikkerheit-dns/runner.py']:
        result['code'] = 1
    if result['code'] == 0:
        result['resources'] = json.loads((args.output / 'stdout.log').read_text())
        probe = execute(args.image, ['-I', '/tests/probe_isolation.py'], tests=tests)
        (args.output / 'probe-stderr.log').write_bytes(probe.pop('stderr'))
        probe_stdout = probe.pop('stdout')
        probe['checks'] = json.loads(probe_stdout) if probe['code'] == 0 else None
        (args.output / 'isolation.json').write_text(json.dumps(probe, indent=2) + '\n')
        if probe['code'] != 0:
            result['code'] = probe['code']
        request = {'schemaVersion': 'sikkerheit-checkdmarc-input-v1', 'domain': 'example.test',
                   'checks': ['spf'], 'dns': [], 'mtaStsPolicy': None}
        smoke = execute(args.image, data=json.dumps(request).encode())
        decoded = json.loads(smoke.pop('stdout')); stderr = smoke.pop('stderr')
        if smoke['code'] != 0 or decoded['state'] != 'needs_input' or decoded['checks'] or not decoded['queries'] or stderr:
            result['code'] = 1
        smoke['output'] = decoded
        (args.output / 'protocol-smoke.json').write_text(json.dumps(smoke, indent=2) + '\n')
        invalid = execute(args.image, data=json.dumps({**request, 'domain': 'u:sensitive-fixture@example.test'}).encode())
        raw = invalid.pop('stdout'); stderr = invalid.pop('stderr')
        if invalid['code'] != 2 or b'sensitive-fixture' in raw + stderr or json.loads(raw).get('reasonCode') != 'invalid_input':
            result['code'] = 1
        invalid['output'] = json.loads(raw)
        (args.output / 'invalid-input.json').write_text(json.dumps(invalid, indent=2) + '\n')
    result['testSources'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(tests.glob('*.py'))}
    (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'code': result['code'], 'image': result['image'], 'evidence': str(args.output)}))
    return result['code']


if __name__ == '__main__':
    raise SystemExit(main())
