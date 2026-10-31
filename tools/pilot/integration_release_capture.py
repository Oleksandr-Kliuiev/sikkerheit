"""Root-only read-only capture into a new private VPS artifact directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from integration_release_guards import inventory, migrations, need
from integration_release_io import IO, private_file, protected_file


def capture(work, scope_sha, io=None):
    work = Path(work)
    raw = private_file(work / 'capture-scope.json', 65536)
    need(hashlib.sha256(raw).hexdigest() == scope_sha, 'capture_scope_pin_mismatch')
    scope = json.loads(raw)
    need(scope.get('schemaVersion') == 'sikkerheit-integration-capture-v1' and scope.get('approved') is True
         and scope.get('targetRoot') == '/srv/sikkerheit-test' and scope.get('project') == 'sikkerheit-test', 'exact_capture_scope_required')
    if io is None:
        need(os.getuid() == 0 and sys.platform == 'linux' and socket.gethostname() == scope['hostname'], 'approved_root_linux_host_required')
        need(work.resolve().parent == Path('/srv/sikkerheit-test-artifacts') and scope.get('work') == str(work.resolve()), 'explicit_private_artifact_target_required')
        io = IO(work, db=scope['dbContainerId'])
    pinned = inventory(Path(__file__).with_name('integration_release_pins.json').read_bytes())
    value = io.snapshot()
    need(value['appId'] == scope['appContainerId'] and value['image'] == scope['previousImageId'], 'capture_app_identity_changed')
    migrations(value['migrations'], pinned, prefix=True)
    config = json.loads(io.run([*io.r.command(value['labels']), '--profile', 'maintenance', 'config', '--format', 'json']).stdout)
    resolved = {}
    for name in ('app', 'migrate'):
        reference = config['services'][name]['image']
        image = json.loads(io.run(['docker', 'image', 'inspect', reference]).stdout)[0]
        resolved[name] = {'reference': reference, 'id': image['Id']}
        need(image['Id'] == scope['previousImageId'], 'capture_compose_binding_changed')
    value['resolvedImages'] = resolved
    io.save('captured-baseline.private', value)
    io.save('captured-compose.private', config)
    operator = {name: protected_file(io.r.OPERATOR / name).decode('utf-8') for name in ('control.py', 'context.json')}
    io.save('captured-operator.private', operator)
    names = ('captured-baseline.private', 'captured-compose.private', 'captured-operator.private')
    result = {'captured': True, 'readOnly': True, 'imageId': value['image'], 'migrationCount': len(value['migrations']),
              'privateInputsStayOnVps': True, 'files': {n + '.json': hashlib.sha256((work / (n + '.json')).read_bytes()).hexdigest() for n in names}}
    io.save('capture-summary', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True); parser.add_argument('--scope-sha256', required=True)
    args = parser.parse_args()
    print(json.dumps(capture(args.work, args.scope_sha256)))
