"""Owned, bounded Docker invocations for scanner qualification. No shell or shared daemon configuration changes."""
import os
from pathlib import Path
import re
import selectors
import subprocess
import time
import uuid
import json


class ExecutionFailure(Exception):
    pass


def bounded(argv, data=None, timeout=30, maximum=1048576, env=None, cancelled=None):
    if cancelled is not None and not callable(cancelled):
        raise ExecutionFailure('invalid_cancellation')
    if cancelled is not None and cancelled():
        raise ExecutionFailure('cancelled')
    if data is not None and len(data) > maximum:
        raise ExecutionFailure('input_limit')
    process = subprocess.Popen(argv, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    deadline = time.monotonic() + timeout
    offset = 0
    try:
        with selectors.DefaultSelector() as selector:
            for stream, kind in ((process.stdout, 'stdout'), (process.stderr, 'stderr')):
                os.set_blocking(stream.fileno(), False); selector.register(stream, selectors.EVENT_READ, kind)
            if process.stdin is not None:
                os.set_blocking(process.stdin.fileno(), False); selector.register(process.stdin, selectors.EVENT_WRITE, 'stdin')
            while selector.get_map():
                if cancelled is not None and cancelled():
                    raise ExecutionFailure('cancelled')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ExecutionFailure('timeout')
                for key, _ in selector.select(min(0.2, remaining)):
                    stream, kind = key.fileobj, key.data
                    if kind == 'stdin':
                        try:
                            offset += os.write(stream.fileno(), data[offset:offset + 8192])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            offset = len(data)
                        if offset == len(data):
                            selector.unregister(stream); stream.close()
                    else:
                        chunk = os.read(stream.fileno(), 8192)
                        if not chunk:
                            selector.unregister(stream); stream.close(); continue
                        buffers[kind].extend(chunk)
                        if sum(len(buffer) for buffer in buffers.values()) > maximum:
                            raise ExecutionFailure('output_limit')
            return {'code': process.wait(timeout=max(0.01, deadline - time.monotonic())),
                    'stdout': bytes(buffers['stdout']), 'stderr': bytes(buffers['stderr'])}
    finally:
        if process.poll() is None:
            process.kill(); process.wait(timeout=5)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None and not stream.closed:
                stream.close()


def docker(args, **kwargs):
    result = bounded(['docker', *args], **kwargs)
    if result['code'] != 0:
        raise ExecutionFailure('docker_command_failed')
    return result['stdout']


def security_options(daemon):
    options = ['no-new-privileges']
    rootless = 'name=rootless' in daemon.get('SecurityOptions', [])
    if rootless:
        if daemon.get('OSType') != 'linux' or daemon.get('CgroupVersion') != '2' or daemon.get('CgroupDriver') != 'systemd':
            raise ExecutionFailure('rootless_cgroups_required')
        # Rootless Docker does not support AppArmor. Avoid its privileged profile lookup;
        # keep user namespaces, seccomp, dropped capabilities, no-new-privileges and all cgroup limits.
        # This option is never applied to the shared/rootful daemon.
        options.append('apparmor=unconfined')
    return options


def execute(image, command=(), data=None, tests=None, timeout=15, owner=None):
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
        raise ExecutionFailure('immutable_image_required')
    if owner is not None and not re.fullmatch(r'[0-9a-f]{32}', owner):
        raise ExecutionFailure('invalid_controller_identity')
    deadline = time.monotonic() + timeout
    def phase(args):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ExecutionFailure('timeout')
        return docker(args, timeout=min(5, remaining))

    label = 'sikkerheit.external.owned=' + uuid.uuid4().hex
    container = None
    daemon = json.loads(phase(['info', '--format', '{{json .}}']))
    options = security_options(daemon)
    image_info = json.loads(phase(['image', 'inspect', image]))[0]
    architecture = image_info['Architecture']
    if architecture not in ('amd64', 'arm64') or image_info['Os'] != 'linux':
        raise ExecutionFailure('unsupported_image_platform')
    args = ['create', '--platform', 'linux/' + architecture, '--interactive', '--label', label, '--network', 'none', '--read-only', '--cap-drop', 'ALL',
            '--user', '65532:65532', '--memory', '256m', '--memory-swap', '256m',
            '--cpus', '0.5', '--pids-limit', '32', '--ulimit', 'nofile=64:64',
            '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16777216']
    for option in options:
        args += ['--security-opt', option]
    if owner is not None:
        args += ['--label', 'sikkerheit.external.controller=' + owner]
    if tests is not None:
        tests = Path(tests).resolve()
        if not tests.is_dir() or any(c in str(tests) for c in ',\r\n'):
            raise ExecutionFailure('invalid_test_directory')
        args += ['--mount', 'type=bind,src=' + str(tests) + ',dst=/tests,readonly', '--entrypoint', 'python']
    try:
        container = phase([*args, image, *command]).decode().strip()
        if not re.fullmatch(r'[0-9a-f]{64}', container):
            raise ExecutionFailure('invalid_container_identity')
        inspection = json.loads(phase(['inspect', container]))[0]
        config = inspection['HostConfig']
        if inspection['Config']['Image'] != image or inspection['Config']['User'] != '65532:65532' \
                or config['NetworkMode'] != 'none' or not config['ReadonlyRootfs'] or config['Privileged'] \
                or config['Memory'] != 268435456 or config['MemorySwap'] != 268435456 \
                or config['NanoCpus'] != 500000000 or config['PidsLimit'] != 32 or config['CapDrop'] != ['ALL'] \
                or set(config['SecurityOpt']) != set(options) \
                or 'apparmor=unconfined' in options and inspection.get('AppArmorProfile') != 'unconfined':
            raise ExecutionFailure('isolation_mismatch')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ExecutionFailure('timeout')
        result = bounded(['docker', 'start', '--attach', '--interactive', container], data=data, timeout=remaining)
        state = json.loads(phase(['inspect', container]))[0]['State']
        if state['Running']:
            raise ExecutionFailure('container_still_running')
        result['code'] = state['ExitCode']
        result.update({'container': container, 'image': image, 'architecture': architecture, 'hostConfig': config, 'state': state,
                       'imageEntrypoint': image_info['Config']['Entrypoint']})
        return result
    finally:
        # Recover a create outcome by the unique ownership label; never remove an unrelated container by name.
        if container is None or not re.fullmatch(r'[0-9a-f]{64}', container):
            matches = docker(['ps', '--all', '--quiet', '--no-trunc', '--filter', 'label=' + label], timeout=5).decode().split()
        else:
            matches = [container]
        for owned in matches:
            if re.fullmatch(r'[0-9a-f]{64}', owned):
                docker(['rm', '--force', owned], timeout=5)
