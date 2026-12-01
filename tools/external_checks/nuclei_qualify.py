"""Bounded, owned local Nuclei fixture container. No host/service target or arbitrary command accepted."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from containers import bounded, docker, ExecutionFailure
from nuclei_adapter.registry import decode, InvalidNucleiInput

ROOT = Path(__file__).resolve().parent
IMAGE = re.compile(r'^sha256:[0-9a-f]{64}$')


def safe_path(path):
    path = Path(path).absolute()
    if any(c in str(path) for c in ',\r\n\x00') or path.is_symlink():
        raise InvalidNucleiInput('invalid_qualification_path')
    return path


def qualify(image, output, fixtures=None):
    if not IMAGE.fullmatch(image) or os.getuid() == 0:
        raise InvalidNucleiInput('immutable_image_and_unprivileged_caller_required')
    output = safe_path(output)
    if output.exists(): raise InvalidNucleiInput('fresh_qualification_directory_required')
    output.mkdir(parents=True, mode=0o700)
    if fixtures is not None:
        fixtures = safe_path(fixtures)
        if not fixtures.is_dir() or set(p.name for p in fixtures.iterdir()) != {'cert.pem', 'key.pem'}:
            raise InvalidNucleiInput('own_https_fixtures_required')
        for path in fixtures.iterdir():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size < 16384:
                raise InvalidNucleiInput('own_https_fixtures_required')
    details = json.loads(docker(['image', 'inspect', image], timeout=5))[0]
    if details['Os'] != 'linux' or details['Architecture'] != 'amd64':
        raise InvalidNucleiInput('linux_amd64_image_required')
    config_id = details['Id']
    owner = uuid.uuid4().hex
    name = 'sikkerheit-nuclei-qualification-' + owner
    label = 'sikkerheit.nuclei.qualification=' + owner
    receipt = {'owner': owner, 'name': name, 'image': image, 'imageConfig': config_id,
               'qualificationOnly': True, 'service': 'https' if fixtures else 'http',
               'fixtureProbeSha256': hashlib.sha256((ROOT / 'nuclei_native_probe.py').read_bytes()).hexdigest()}
    (output / 'owner.json').write_text(json.dumps(receipt, indent=2) + '\n')
    args = ['create', '--name', name, '--label', label, '--platform', 'linux/amd64',
            '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--user', '65532:65532', '--memory', '256m', '--memory-swap', '256m', '--cpus', '0.5',
            '--pids-limit', '32', '--ulimit', 'nofile=64:64', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16777216',
            '--mount', f'type=bind,src={ROOT / "nuclei_native_probe.py"},dst=/probe.py,readonly']
    if fixtures: args += ['--mount', f'type=bind,src={fixtures},dst=/fixtures,readonly']
    args += ['--entrypoint', 'timeout', image, '--signal=KILL', '90s', 'python', '-I', '/probe.py']
    if fixtures: args += ['--https']
    try:
        identity = docker(args, timeout=10).decode().strip()
        if not re.fullmatch(r'[0-9a-f]{64}', identity): raise ExecutionFailure('invalid_owned_container')
        measured = bounded(['docker', 'start', '--attach', identity], timeout=95)
        state = json.loads(docker(['inspect', identity], timeout=5))[0]
        host = state['HostConfig']
        if state['Image'] != config_id or state['Config']['Labels'].get(label.split('=')[0]) != owner \
                or host['NetworkMode'] != 'none' or not host['ReadonlyRootfs'] \
                or state['Config']['User'] != '65532:65532' or host['CapDrop'] != ['ALL'] \
                or state['State']['Running'] or state['State']['ExitCode'] != 0 or measured['code'] != 0:
            raise ExecutionFailure('nuclei_fixture_execution_failed')
        result = decode(measured['stdout'])
        if result.get('passed') is not True or result.get('qualificationOnly') is not True \
                or result.get('network') != 'none' or len(result.get('cases', [])) != 14:
            raise ExecutionFailure('nuclei_fixture_not_qualified')
        (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        receipt.update({'stdoutSha256': hashlib.sha256(measured['stdout']).hexdigest(),
                        'stderrSha256': hashlib.sha256(measured['stderr']).hexdigest(),
                        'stderrBytes': len(measured['stderr']), 'hostConfig': host,
                        'mounts': state['Mounts'], 'state': state['State']})
        (output / 'execution.json').write_text(json.dumps(receipt, indent=2) + '\n')
        return result
    finally:
        matches = docker(['ps', '--all', '--quiet', '--no-trunc', '--filter', 'label=' + label], timeout=5).decode().split()
        if len(matches) > 1: raise ExecutionFailure('ambiguous_owned_nuclei_container')
        for identity in matches:
            if not re.fullmatch(r'[0-9a-f]{64}', identity): raise ExecutionFailure('invalid_owned_nuclei_identity')
            state = json.loads(docker(['inspect', identity], timeout=5))[0]
            if state['Name'] != '/' + name or state['Image'] != config_id \
                    or state['Config']['Labels'].get(label.split('=')[0]) != owner:
                raise ExecutionFailure('foreign_nuclei_container')
            docker(['rm', '--force', identity], timeout=5)
        (output / 'cleanup.json').write_text(json.dumps({'ownedContainerAbsent': True, 'owner': owner}) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True); parser.add_argument('--output', required=True)
    parser.add_argument('--https-fixtures')
    args = parser.parse_args()
    try:
        result = qualify(args.image, args.output, args.https_fixtures)
        print(json.dumps({'passed': result['passed'], 'cases': len(result['cases']), 'service': result['service']}))
        return 0
    except Exception:
        print('nuclei_qualification_failed', file=sys.stderr)
        return 1


if __name__ == '__main__': raise SystemExit(main())
