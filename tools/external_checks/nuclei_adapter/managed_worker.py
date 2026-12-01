"""Fixed managed wrapper. Authenticated controller owns provenance and the mounted socket capability."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, '/opt/sikkerheit')
from nuclei_adapter.registry import closed, decode, InvalidNucleiInput, load
from nuclei_adapter.arguments import validate_request
from nuclei_adapter.runner import run


def request(raw):
    value = decode(raw, 65536)
    closed(value, ('schemaVersion', 'adapter', 'host', 'service', 'port', 'checks'))
    if value['schemaVersion'] != 'sikkerheit-transport-worker-v1' or value['adapter'] != 'nuclei':
        raise InvalidNucleiInput()
    result = {'schemaVersion': 'sikkerheit-nuclei-request-v1',
              'target': {key: value[key] for key in ('host', 'service', 'port')}, 'checks': value['checks']}
    return validate_request(result, load())


def execute(value, *, executor=run):
    if os.getuid() != 65532: raise InvalidNucleiInput('unprivileged_container_required')
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    if int(status['CapEff'].strip(), 16) or status['NoNewPrivs'].strip() != '1' or status['Seccomp'].strip() != '2':
        raise InvalidNucleiInput('kernel_isolation_required')
    measured = executor(value)
    return {'schemaVersion': 'sikkerheit-transport-output-v1', 'checks': measured['checks'],
            'unsupportedCapabilities': ['positive_only']}


if __name__ == '__main__':
    try: print(json.dumps(execute(request(sys.stdin.buffer.read(65537))), separators=(',', ':')))
    except Exception:
        print('managed_nuclei_failed', file=sys.stderr)
        raise SystemExit(1)
