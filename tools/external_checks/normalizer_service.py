"""Single-slot Unix normalizer. Production requires an owned rootless Docker socket and fixed approved images."""
import argparse
import json
import os
from pathlib import Path
import socket
import signal
import re
import uuid
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from containers import docker, execute, ExecutionFailure
from normalizer_protocol import (MAXIMUM, IMAGE, ProtocolFailure, decode, encode, unpack_request, receipt, receive, send)
from normalizer_state import ControllerState


def private_file(path):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ProtocolFailure('private_file_required')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(MAXIMUM + 1)
        if len(data) > MAXIMUM:
            raise ProtocolFailure('private_file_limit')
        return data
    finally:
        os.close(fd)


def configuration(path, qualification):
    config = decode(private_file(path), ('schemaVersion', 'mode', 'images'))
    if config['schemaVersion'] != 'sikkerheit-normalizer-config-v1' \
            or config['mode'] != ('qualification' if qualification else 'managed') \
            or not isinstance(config['images'], list) or not 1 <= len(config['images']) <= 4 \
            or any(not isinstance(i, str) or not IMAGE.fullmatch(i) for i in config['images']) \
            or len(set(config['images'])) != len(config['images']):
        raise ProtocolFailure('invalid_configuration')
    return config


def require_rootless():
    endpoint = os.environ.get('DOCKER_HOST', '')
    if sys.platform != 'linux' or os.getuid() == 0 or not endpoint.startswith('unix:///'):
        raise ProtocolFailure('rootless_daemon_required')
    info = os.lstat(endpoint[7:])
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o007:
        raise ProtocolFailure('owned_docker_socket_required')
    # The endpoint is explicit: Docker contexts/TLS/remote settings cannot redirect this process.
    for name in ('DOCKER_CONTEXT', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH'):
        os.environ.pop(name, None)
    daemon = json.loads(docker(['info', '--format', '{{json .}}'], timeout=5))
    if daemon.get('OSType') != 'linux' or 'name=rootless' not in daemon.get('SecurityOptions', []):
        raise ProtocolFailure('rootless_daemon_required')


class Normalizer:
    def __init__(self, config, key, executor=execute, instance=None):
        if len(key) != 32:
            raise ProtocolFailure('invalid_key')
        self.config, self.key, self.executor = config, key, executor
        self.instance = instance or uuid.uuid4().hex
        if not re.fullmatch(r'[0-9a-f]{32}', self.instance):
            raise ProtocolFailure('invalid_controller_identity')
        self.seen = {}

    def handle(self, data, now=None):
        now = int(time.time()) if now is None else now
        request, raw_input = unpack_request(data, self.key, self.config['images'], now)
        self.seen = {nonce: expires for nonce, expires in self.seen.items() if expires > now}
        if request['requestId'] in self.seen:
            raise ProtocolFailure('replayed_request')
        if len(self.seen) >= 1024:
            raise ProtocolFailure('request_capacity')
        # Consume before executing; retries need a new authenticated request and persistent Host reservation.
        self.seen[request['requestId']] = request['expiresAt']
        result = self.executor(request['imageId'], data=raw_input, timeout=15, owner=self.instance)
        if result['code'] != 0 or result['stderr']:
            raise ProtocolFailure('normalizer_failed')
        output = result['stdout']
        parsed = decode(output, ('schemaVersion', 'state', 'queries', 'needsPolicy', 'checks'))
        if parsed['schemaVersion'] != 'sikkerheit-checkdmarc-output-v1' or parsed['state'] not in ('needs_input', 'result'):
            raise ProtocolFailure('invalid_output')
        return receipt(data, request, output, self.key, self.config['mode'])


def serve(path, normalizer, stop=None, ready=None, ownership=None):
    path = Path(path)
    parent = path.parent
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o027:
        raise ProtocolFailure('private_socket_directory_required')
    # Never unlink an existing socket. A stale path requires an operator to establish ownership first.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        if ownership is None:
            listener.bind(str(path)); os.chmod(path, 0o660); owned = path.lstat().st_ino
        else:
            owned = ownership.bind(listener)
        try:
            listener.listen(4); listener.settimeout(0.2)
            if ready is not None:
                ready.set()
            while stop is None or not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                with connection:
                    try:
                        data = receive(connection, time.monotonic() + 5)
                        result = normalizer.handle(data)
                        connection.settimeout(5); send(connection, result)
                    except (ProtocolFailure, ExecutionFailure, OSError, ValueError, TypeError):
                        # No arbitrary error text, raw worker output or authentication oracle on the socket.
                        try:
                            connection.settimeout(1); send(connection, encode({'protocol': 'sikkerheit-normalizer-error-v1', 'code': 'rejected'}))
                        except OSError:
                            pass
        finally:
            if path.exists() and path.lstat().st_ino == owned:
                path.unlink()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--socket', required=True); parser.add_argument('--key', required=True)
    parser.add_argument('--config', required=True); parser.add_argument('--qualification', action='store_true')
    parser.add_argument('--instance')
    parser.add_argument('--state', help='Private durable ownership directory; defaults next to the private config')
    args = parser.parse_args()
    def terminate(_number, _frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, terminate)
    try:
        config = configuration(args.config, args.qualification)
        key = private_file(args.key)
        if not args.qualification:
            require_rootless()
        # Preflight exact local image IDs. No pull, build, mutable tag, command or mount is exposed by the protocol.
        for image in config['images']:
            info = json.loads(docker(['image', 'inspect', image], timeout=5))[0]
            if info['Id'] != image or info['Os'] != 'linux' or info['Architecture'] not in ('arm64', 'amd64'):
                raise ProtocolFailure('invalid_local_image')
        normalizer = Normalizer(config, key, instance=args.instance)
        state = args.state or str(Path(args.config).resolve().parent / '.normalizer-state')
        with ControllerState(state, args.socket, normalizer.instance, config['images']) as ownership:
            serve(args.socket, normalizer, ownership=ownership)
    except KeyboardInterrupt:
        return 0
    except (ProtocolFailure, ExecutionFailure, OSError, ValueError, TypeError, KeyError):
        print('normalizer_service_failed', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
