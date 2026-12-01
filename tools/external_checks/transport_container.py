"""Owned rootless network-none tunnel qualification container. No production runner registration."""
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

from containers import docker, bounded, security_options, ExecutionFailure


def execute(image, broker_socket, data, timeout=30, diagnostics=None, owner=None, broker_uid=None,
            cancelled=None, on_cleanup=None):
    tracking = {'attempted': False, 'confirmed': False}
    try:
        return _execute(image, broker_socket, data, timeout, diagnostics, owner, broker_uid, cancelled, tracking)
    finally:
        if on_cleanup is not None: on_cleanup(not tracking['attempted'] or tracking['confirmed'])


def _execute(image, broker_socket, data, timeout, diagnostics, owner, broker_uid, cancelled, tracking):
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image) or not isinstance(data, bytes) or not 0 < len(data) <= 65536:
        raise ExecutionFailure('invalid_transport_request')
    if os.getuid() == 0 or os.environ.get('DOCKER_HOST') != f'unix:///run/user/{os.getuid()}/docker.sock':
        raise ExecutionFailure('owned_rootless_daemon_required')
    engine = Path(f'/run/user/{os.getuid()}/docker.sock').lstat()
    if not stat.S_ISSOCK(engine.st_mode) or engine.st_uid != os.getuid(): raise ExecutionFailure('unowned_daemon')
    path = Path(broker_socket).absolute()
    parent, info = path.parent.lstat(), path.lstat()
    managed = broker_uid is not None
    if managed and owner is None: raise ExecutionFailure('managed_transport_owner_required')
    if managed and (type(broker_uid) is not int or broker_uid <= 0 or broker_uid == os.getuid()):
        raise ExecutionFailure('separate_host_identity_required')
    expected_uid = broker_uid if managed else os.getuid()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != expected_uid or parent.st_mode & (0o027 if managed else 0o077) \
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid != expected_uid or info.st_mode & 0o777 != 0o666 \
            or any(c in str(path) for c in ',\r\n'):
        raise ExecutionFailure('private_container_broker_required')
    identity = info.st_dev, info.st_ino
    label = 'sikkerheit.transport.owned=' + uuid.uuid4().hex
    container = None
    deadline = time.monotonic() + timeout
    def phase(args):
        if cancelled is not None and cancelled(): raise ExecutionFailure('cancelled')
        remaining = deadline - time.monotonic()
        if remaining <= 0: raise ExecutionFailure('timeout')
        return docker(args, timeout=min(5, remaining))
    daemon = json.loads(phase(['info', '--format', '{{json .}}']))
    if 'name=rootless' not in daemon.get('SecurityOptions', []): raise ExecutionFailure('rootless_required')
    options = security_options(daemon)
    args = ['create', '--pull', 'never', '--interactive', '--label', label, '--network', 'none', '--read-only', '--cap-drop', 'ALL',
            '--user', '65532:65532', '--memory', '256m', '--memory-swap', '256m', '--cpus', '0.5',
            '--pids-limit', '32', '--ulimit', 'nofile=64:64', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16777216',
            '--mount', f'type=bind,src={path},dst=/broker.sock,readonly']
    for option in options: args += ['--security-opt', option]
    for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'):
        args += ['--env', name + '=']
    ownership_acquired = False
    try:
        if owner is not None:
            from transport_state import TransportState
            from transport_managed_state import ManagedTransportState
            if not isinstance(owner, ManagedTransportState if managed else TransportState): raise ExecutionFailure('transport_owner_required')
            label = owner.acquire_execution(image, path)
            ownership_acquired = True
            # Update the create label only after the held owner journal has been validated.
            args[args.index('--label') + 1] = label
        tracking['attempted'] = True
        container = phase([*args, image]).decode().strip()
        if not re.fullmatch(r'[0-9a-f]{64}', container): raise ExecutionFailure('invalid_container_identity')
        inspection = json.loads(phase(['inspect', container]))[0]
        config = inspection['HostConfig']; mounts = inspection['Mounts']
        if inspection['Config']['Image'] != image or inspection['Config']['User'] != '65532:65532' \
                or config['NetworkMode'] != 'none' or not config['ReadonlyRootfs'] or config['Privileged'] \
                or config['CapDrop'] != ['ALL'] or config['Memory'] != 268435456 or config['MemorySwap'] != 268435456 \
                or config['NanoCpus'] != 500000000 or config['PidsLimit'] != 32 \
                or set(config['SecurityOpt']) != set(options) or len(mounts) != 1 \
                or any(m.get('Type') != 'bind' or m.get('Source') != str(path) or m.get('Destination') != '/broker.sock'
                       or m.get('RW') for m in mounts):
            raise ExecutionFailure('transport_isolation_mismatch')
        info = path.lstat()
        if (info.st_dev, info.st_ino) != identity: raise ExecutionFailure('broker_socket_changed')
        measured = bounded(['docker', 'start', '--attach', '--interactive', container], data=data,
                           timeout=max(0.01, deadline - time.monotonic()), cancelled=cancelled)
        if managed and measured['stderr']: raise ExecutionFailure('managed_transport_failed')
        if diagnostics is not None: diagnostics(measured)
        state = json.loads(phase(['inspect', container]))[0]['State']
        if state['Running'] or state['ExitCode'] != 0 or measured['code'] != 0:
            raise ExecutionFailure('transport_probe_failed')
        value = json.loads(measured['stdout'])
        if managed and (set(value) != {'schemaVersion', 'checks', 'unsupportedCapabilities'}
                        or value['schemaVersion'] != 'sikkerheit-transport-output-v1'):
            raise ExecutionFailure('invalid_managed_transport_output')
        if not managed and (value.get('passed') is not True or value.get('qualificationOnly') is not True):
            raise ExecutionFailure('transport_probe_not_qualified')
        return {'result': value, 'image': image, 'hostConfig': config, 'mounts': mounts,
                'state': {k: state[k] for k in ('Running', 'ExitCode', 'OOMKilled', 'Error')}}
    finally:
        try:
            if owner is not None and not ownership_acquired:
                # Failed ownership validation must not observe or remove another invocation's resources.
                matches = []
            else:
                matches = [container] if container and re.fullmatch(r'[0-9a-f]{64}', container) else \
                    docker(['ps', '--all', '--quiet', '--no-trunc', '--filter', 'label=' + label], timeout=5).decode().split()
            if len(matches) > 1: raise ExecutionFailure('ambiguous_transport_container')
            for owned in matches:
                if not re.fullmatch(r'[0-9a-f]{64}', owned): raise ExecutionFailure('ambiguous_transport_container')
                details = json.loads(docker(['inspect', owned], timeout=5))[0]
                if details['Config']['Image'] != image or details['Config']['Labels'].get(label.split('=')[0]) != label.split('=')[1]:
                    raise ExecutionFailure('unowned_transport_container')
                docker(['rm', '--force', owned], timeout=5)
            if ownership_acquired or owner is None:
                remaining = docker(['ps', '--all', '--quiet', '--no-trunc', '--filter', 'label=' + label], timeout=5).decode().split()
                if remaining: raise ExecutionFailure('transport_cleanup_unconfirmed')
            tracking['confirmed'] = True
        finally:
            if ownership_acquired: owner.release_execution()
