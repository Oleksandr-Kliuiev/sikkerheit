"""Isolated native Linux qualification; existing local Docker image, synthetic files, no network."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from uuid import uuid4


class QualificationError(ValueError):
    pass


def invoke(arguments, *, timeout=40, combined=False, check=True):
    environment = dict(os.environ)
    for key in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH'):
        environment.pop(key, None)
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout, env=environment)
    if check and result.returncode:
        raise QualificationError('local_docker_operation_failed')
    return (result.stdout + result.stderr if combined else result.stdout).strip()


def local_context():
    context = invoke(['docker', 'context', 'show'])
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', context):
        raise QualificationError('invalid_local_context')
    endpoint = invoke(['docker', 'context', 'inspect', context, '--format', '{{.Endpoints.docker.Host}}'])
    if not endpoint.startswith('unix:///'):
        raise QualificationError('local_unix_docker_required')
    return context


def freeze_sources(root, work):
    source = root / 'tools/password_audit'
    files = [*source.glob('*.py'), *source.glob('*.sh'), *source.joinpath('tests').glob('*.py'),
        source / 'catalog.json', source / 'session-messages.json', source / 'examples/multi-browser-demo.json']
    frozen = work / 'frozen/tools/password_audit'
    hashes = {}
    for path in files:
        relative = path.relative_to(source)
        target = frozen / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        target.chmod(0o444)
        hashes[str(relative)] = hashlib.sha256(target.read_bytes()).hexdigest()
    return frozen, hashes


def run_profile(docker, image, source, work, name, run_id):
    user = '0:0' if name == 'root-refusal' else '1000:1000'
    # /tmp may be a volatile tmpfs; retain only synthetic proof on this container's /var/tmp until docker cp.
    evidence_path = '/var/tmp/sikkerheit-password-proof-' + run_id
    arguments = ['create', '--pull=never', '--name', 'sikkerheit-password-' + name + '-' + run_id,
        '--label', 'sikkerheit.password-qualification=' + run_id, '--network', 'none', '--user', user,
        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '128', '--memory', '512m', '--cpus', '2',
        '--mount', f'type=bind,src={source},dst=/work/tools/password_audit,readonly',
        '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env', 'TMPDIR=/tmp',
        '--env', 'SIKKERHEIT_SESSION_PROOF_ROOT=' + evidence_path, '--entrypoint', '/usr/bin/python3']
    if name == 'tmpfs-probe':
        arguments += ['--tmpfs', '/tmp:rw,nosuid,nodev,noexec,mode=1777,size=134217728']
    elif name == 'volume-user':
        arguments += ['--mount', 'type=volume,dst=/tmp']
    arguments += [image, '-I', '-m', 'unittest', 'discover', '-s', '/work/tools/password_audit/tests', '-v']
    if name == 'root-refusal':
        arguments += ['-p', 'test_linux_native.py', '-k', 'LinuxRootNativeTests']
    elif name == 'tmpfs-probe':
        arguments += ['-p', 'test_linux_native.py', '-k', 'LinuxFilesystemProbeTests']
    container = invoke([*docker, *arguments])
    if not re.fullmatch(r'[0-9a-f]{64}', container):
        raise QualificationError('invalid_created_container_identity')
    print(json.dumps({'profile': name, 'state': 'running', 'container': container[:12]}), flush=True)
    try:
        inspection = json.loads(invoke([*docker, 'inspect', container, '--format', '''{"network":{{json .HostConfig.NetworkMode}},"user":{{json .Config.User}},"privileged":{{json .HostConfig.Privileged}},"capDrop":{{json .HostConfig.CapDrop}},"image":{{json .Image}},"mounts":{{json .Mounts}}}''']))
        if inspection['network'] != 'none' or inspection['user'] != user or inspection['privileged'] \
                or inspection['capDrop'] != ['ALL'] or inspection['image'] != image:
            raise QualificationError('container_isolation_mismatch')
        binds = [mount for mount in inspection['mounts'] if mount['Type'] == 'bind']
        if len(binds) != 1 or binds[0]['Source'] != str(source) or binds[0]['RW'] \
                or binds[0]['Destination'] != '/work/tools/password_audit':
            raise QualificationError('container_source_mount_mismatch')
        log = invoke([*docker, 'start', '--attach', container], timeout=60, combined=True, check=False)
        # docker start attaches stdout/stderr; use docker logs after exit for one complete ordered log.
        log = invoke([*docker, 'logs', container], combined=True) or log
        (work / (name + '.log')).write_text(log + '\n')
        exit_code = int(invoke([*docker, 'inspect', container, '--format', '{{.State.ExitCode}}']))
        counts = re.search(r'Ran (\d+) tests? in ', log)
        if exit_code != 0 or not counts or not re.search(r'^OK(?: \(skipped=\d+\))?$', log, re.MULTILINE):
            raise QualificationError('native_linux_tests_failed')
        skipped = re.search(r'^OK \(skipped=(\d+)\)$', log, re.MULTILINE)
        result = {'name': name, 'image': image, 'user': user, 'network': inspection['network'],
            'tests': int(counts[1]), 'skipped': int(skipped[1]) if skipped else 0, 'exitCode': exit_code}
        if name != 'root-refusal':
            destination = work / name
            destination.mkdir()
            invoke([*docker, 'cp', container + ':' + evidence_path + '/.', str(destination)])
            profile_file = 'linux-probe.json' if name == 'tmpfs-probe' else 'linux-profile.json'
            result['linux'] = json.loads((destination / profile_file).read_text())
        print(json.dumps({**result, 'state': 'passed'}), flush=True)
        return result
    finally:
        invoke([*docker, 'rm', '--force', '--volumes', container])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, help='Full ID of an existing local image with /usr/bin/python3')
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', args.image):
        raise QualificationError('existing_image_id_required')
    root = Path(__file__).resolve().parents[2]
    work = args.work.resolve()
    if not args.work.is_absolute() or not work.is_relative_to(root / '.dev'):
        raise QualificationError('new_workspace_dev_directory_required')
    context = local_context()
    docker = ['docker', '--context', context]
    image = invoke([*docker, 'image', 'inspect', args.image, '--format', '{{.Id}}'])
    if image != args.image:
        raise QualificationError('existing_image_id_required')
    work.mkdir(mode=0o700)
    source, hashes = freeze_sources(root, work)
    run_id = uuid4().hex[:16]
    results = []
    for profile in ('overlay-user', 'tmpfs-probe', 'volume-user', 'root-refusal'):
        results.append(run_profile(docker, image, source, work, profile, run_id))
    current = {path: hashlib.sha256((root / 'tools/password_audit' / path).read_bytes()).hexdigest() for path in hashes}
    if current != hashes:
        raise QualificationError('source_changed_during_qualification')
    summary = {'status': 'passed', 'context': context, 'image': image, 'sourceSha256': hashes, 'profiles': results,
        'scope': 'owned_local_containers_synthetic_files_pty_only', 'nativeDesktopLoginQualified': False}
    (work / 'qualification.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps({'status': 'passed', 'profiles': len(results), 'tests': sum(row['tests'] for row in results)}), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (QualificationError, OSError, ValueError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, QualificationError) else 'qualification_failed'
        print('password_linux_qualification_failed: ' + message, file=sys.stderr)
        raise SystemExit(1) from None
