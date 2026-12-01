"""Authenticated bounded-slot managed runner. Admission precedes the Host execution deadline."""
import argparse
import base64
import hmac
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import uuid
import socket
import threading
from contextlib import ExitStack

sys.path.insert(0, str(Path(__file__).resolve().parent))
from normalizer_protocol import (decode, encode, digest, signature, DIGEST, IMAGE, ProtocolFailure, receive, send)
from normalizer_service import private_file, require_rootless
from transport_container import execute
from transport_managed_state import ManagedTransportServiceState, ManagedTransportSlotState
from transport_worker import request as worker_request
from transport_replays import consume
from transport_adapter.protocol import read
from transport_slots import Slots, TOKEN
import transport_admission as admission

REQUEST = 'sikkerheit-transport-request-v2'
RECEIPT = 'sikkerheit-transport-receipt-v2'


def validate_worker(value):
    if value.get('adapter') == 'nuclei':
        from nuclei_adapter.managed_worker import request
        return request(encode(value))
    return worker_request(encode(value))


def configuration(path):
    value = decode(private_file(path), ('schemaVersion', 'hostUid', 'brokerDirectory', 'profiles', 'slots'))
    if value['schemaVersion'] != 'sikkerheit-transport-config-v2' or type(value['slots']) is not int or not 1 <= value['slots'] <= 4 \
            or type(value['hostUid']) is not int \
            or value['hostUid'] <= 0 or value['hostUid'] == os.getuid() \
            or not isinstance(value['brokerDirectory'], str) or not isinstance(value['profiles'], list) \
            or not 1 <= len(value['profiles']) <= 4:
        raise ProtocolFailure('invalid_transport_configuration')
    root = Path(value['brokerDirectory'])
    if not root.is_absolute() or len(os.fsencode(root)) > 60 or any(c in str(root) for c in ',\r\n\0'):
        raise ProtocolFailure('invalid_broker_directory')
    for path in [root, *root.parents]:
        if path.is_symlink(): raise ProtocolFailure('invalid_broker_directory')
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != value['hostUid'] or info.st_mode & 0o027:
        raise ProtocolFailure('invalid_broker_directory')
    images = set()
    for profile in value['profiles']:
        if not isinstance(profile, dict) or set(profile) != {'adapter', 'imageId', 'checks'} \
                or profile['adapter'] not in ('ssh-audit', 'testssl', 'nuclei') \
                or not isinstance(profile['imageId'], str) or not IMAGE.fullmatch(profile['imageId']) \
                or profile['imageId'] in images:
            raise ProtocolFailure('invalid_transport_profile')
        sample = {'schemaVersion': 'sikkerheit-transport-worker-v1', 'adapter': profile['adapter'],
                  'host': 'example.invalid', 'service': 'ssh' if profile['adapter'] == 'ssh-audit'
                  else 'http' if profile['adapter'] == 'nuclei' else 'tls', 'checks': profile['checks']}
        if profile['adapter'] == 'nuclei': sample['port'] = 80
        validate_worker(sample)
        images.add(profile['imageId'])
    return value


def unpack(data, key, config, now):
    value = decode(data, ('protocol', 'requestId', 'expiresAt', 'imageId', 'executionBinding', 'admissionBinding',
                          'admissionToken', 'inputSha256', 'input', 'signature'))
    try:
        profiles = [p for p in config['profiles'] if p['imageId'] == value['imageId']]
        if value['protocol'] != REQUEST or str(uuid.UUID(value['requestId'])) != value['requestId'] \
                or type(value['expiresAt']) is not int or not now < value['expiresAt'] <= now + 90 \
                or len(profiles) != 1 or not DIGEST.fullmatch(value['executionBinding']) \
                or not DIGEST.fullmatch(value['admissionBinding']) or not TOKEN.fullmatch(value['admissionToken']) \
                or not DIGEST.fullmatch(value['inputSha256']) or not DIGEST.fullmatch(value['signature']) \
                or not isinstance(value['input'], str) or len(value['input']) > 87384:
            raise ValueError()
        expected = signature(key, (REQUEST, value['requestId'], value['expiresAt'], value['imageId'],
                                   value['executionBinding'], value['admissionBinding'], value['admissionToken'], value['inputSha256']))
        if not hmac.compare_digest(expected, value['signature']): raise ValueError()
        raw = base64.b64decode(value['input'], validate=True)
        if base64.b64encode(raw).decode() != value['input'] or digest(raw) != value['inputSha256']: raise ValueError()
        request = read(raw)
        required = {'schemaVersion', 'adapter', 'brokerSocket', 'host', 'service', 'checks'}
        if not isinstance(request, dict): raise ValueError()
        if request.get('adapter') == 'nuclei': required.add('port')
        if set(request) != required: raise ValueError()
        if request['schemaVersion'] != 'sikkerheit-transport-input-v1' or request['adapter'] != profiles[0]['adapter'] \
                or sorted(request['checks']) != sorted(profiles[0]['checks']): raise ValueError()
        path = Path(request['brokerSocket'])
        if path.parent != Path(config['brokerDirectory']) or not re.fullmatch(r'[0-9a-f]{32}\.sock', path.name):
            raise ValueError()
        worker = {k: request[k] for k in ('adapter', 'host', 'service', 'checks')}
        if request['adapter'] == 'nuclei': worker['port'] = request['port']
        worker['schemaVersion'] = 'sikkerheit-transport-worker-v1'
        validate_worker(worker)
        return value, path, encode(worker)
    except (ValueError, TypeError, AttributeError, KeyError):
        raise ProtocolFailure('invalid_transport_request') from None


class TransportService:
    def __init__(self, config, key, owner, slots, executor=execute):
        if len(key) != 32 or not any(key): raise ProtocolFailure('invalid_key')
        self.config, self.key, self.owner, self.slots, self.executor = config, key, owner, slots, executor
        if slots.snapshot()['capacity'] != config['slots']: raise ProtocolFailure('transport_capacity_mismatch')
        self.seen = {}
        self.lock = threading.Lock()

    def nonce(self, request, now):
        with self.lock:
            self.seen = {key: expires for key, expires in self.seen.items() if expires > now}
            if request['requestId'] in self.seen or len(self.seen) >= 1024: raise ProtocolFailure('replayed_transport_request')
            self.seen[request['requestId']] = request['expiresAt']

    def handle(self, data, now=None):
        now = int(time.time()) if now is None else now
        header = read(data)
        if not isinstance(header, dict): raise ProtocolFailure('invalid_transport_request')
        if header.get('protocol') == admission.REQUEST:
            request = admission.unpack(data, self.key, [p['imageId'] for p in self.config['profiles']], now)
            self.nonce(request, now)
            if request['operation'] == 'admit':
                grant = self.slots.reserve(request['imageId'], request['admissionBinding'])
                return admission.receipt(data, request, self.key, self.config['slots'], 'granted' if grant else 'busy', grant)
            status = self.slots.release(request['token'], request['imageId'], request['admissionBinding'])
            return admission.receipt(data, request, self.key, self.config['slots'], status)
        request, broker, worker = unpack(data, self.key, self.config, now)
        self.nonce(request, now)
        execution = self.slots.acquire(request['admissionToken'], request['imageId'], request['admissionBinding'])
        accepted = int(time.time()); execution.cleanup_verified = True
        try:
            with self.lock: consume(self.owner, request['executionBinding'], request['expiresAt'], now)
            execution.cleanup_verified = False
            result = self.executor(request['imageId'], broker, worker, timeout=min(85, request['expiresAt'] - int(time.time())),
                owner=execution.owner, broker_uid=self.config['hostUid'], cancelled=execution.cancelled.is_set,
                on_cleanup=lambda verified: setattr(execution, 'cleanup_verified', verified))
            if execution.cleanup_verified is not True: raise ProtocolFailure('transport_cleanup_unconfirmed')
            if int(time.time()) >= request['expiresAt'] or execution.cancelled.is_set(): raise ProtocolFailure('transport_deadline')
            output = encode(result['result']); token_hash = digest(execution.grant.token.encode('ascii'))
            fields = (RECEIPT, request['requestId'], digest(data), request['imageId'], request['executionBinding'], digest(output), 'managed',
                      request['admissionBinding'], token_hash, self.config['slots'], execution.grant.expires_at, accepted)
            return encode(dict(zip(('protocol', 'requestId', 'requestSha256', 'imageId', 'executionBinding', 'outputSha256',
                'executionMode', 'admissionBinding', 'grantTokenSha256', 'capacity', 'grantExpiresAt', 'acceptedAt'), fields),
                output=base64.b64encode(output).decode(), signature=signature(self.key, fields)))
        finally:
            self.slots.finish(execution)


def serve_transport(path, service, owner, stop=None, ready=None):
    path = Path(path); info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o027:
        raise ProtocolFailure('private_socket_directory_required')
    capacity = threading.Semaphore(service.config['slots'] + 2)
    children = set(); lock = threading.Lock()
    def handle(connection):
        try:
            with connection:
                try:
                    result = service.handle(receive(connection, time.monotonic() + 5))
                    connection.settimeout(5); send(connection, result)
                except Exception:
                    try:
                        connection.settimeout(1); send(connection, encode({'protocol': 'sikkerheit-transport-error-v2', 'code': 'rejected'}))
                    except OSError: pass
        finally:
            capacity.release()
            with lock: children.discard(threading.current_thread())
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        inode = owner.bind(listener); listener.listen(8); listener.settimeout(.2)
        if ready is not None: ready.set()
        try:
            while stop is None or not stop.is_set():
                try: connection, _ = listener.accept()
                except socket.timeout: continue
                if not capacity.acquire(blocking=False): connection.close(); continue
                thread = threading.Thread(target=handle, args=(connection,), daemon=True)
                with lock: children.add(thread)
                try: thread.start()
                except BaseException:
                    with lock: children.discard(thread)
                    capacity.release(); connection.close(); raise
        finally:
            service.slots.cancel_all()
            with lock: pending = tuple(children)
            for thread in pending: thread.join(timeout=15)
            if any(thread.is_alive() for thread in pending): raise ProtocolFailure('transport_shutdown_unconfirmed')
            if path.exists() and path.lstat().st_ino == inode: path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', required=True); parser.add_argument('--key', required=True)
    parser.add_argument('--config', required=True); parser.add_argument('--state', required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        require_rootless(); config = configuration(args.config); key = private_file(args.key)
        images = [p['imageId'] for p in config['profiles']]
        with ExitStack() as resources:
            state = Path(args.state)
            state.mkdir(mode=0o700, parents=True, exist_ok=True)
            state_info = state.lstat()
            if not stat.S_ISDIR(state_info.st_mode) or state_info.st_uid != os.getuid() or state_info.st_mode & 0o077:
                raise ProtocolFailure('private_state_directory_required')
            owner = resources.enter_context(ManagedTransportServiceState(state / 'service', args.socket, uuid.uuid4().hex, images))
            owners = []
            for index in range(config['slots']):
                directory = state / ('slot-' + str(index)); directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                slot = resources.enter_context(ManagedTransportSlotState(directory, directory / 'owner.sock', uuid.uuid4().hex, images))
                marker = resources.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)); slot.bind(marker)
                owners.append(slot)
            serve_transport(args.socket, TransportService(config, key, owner, Slots(owners)), owner)
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception:
        print('managed_transport_service_failed', file=sys.stderr)
        return 1


if __name__ == '__main__': raise SystemExit(main())
