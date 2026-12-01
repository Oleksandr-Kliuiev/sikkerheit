"""Explicit local C#/Python wire qualification; no scanner, Docker, TCP or external service."""
import argparse
import json
import os
from pathlib import Path
import socket
import sys
import threading
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from transport_service import TransportService, serve_transport
from transport_slots import Slots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', type=Path, required=True)
    args = parser.parse_args()
    root = args.socket.parent
    if not root.is_dir() or len(os.fsencode(args.socket)) > 100:
        raise ValueError('private_local_socket_required')
    key = bytes(range(1, 33))  # Public synthetic test key, never a runtime credential.
    profiles = [
        {'adapter': 'ssh-audit', 'imageId': 'sha256:' + 'a' * 64, 'checks': ['ssh_algorithms']},
        {'adapter': 'testssl', 'imageId': 'sha256:' + 'b' * 64,
         'checks': ['certificate_chain', 'certificate_hostname', 'certificate_expiry', 'tls_protocols', 'tls_ciphers']},
        {'adapter': 'nuclei', 'imageId': 'sha256:' + 'c' * 64,
         'checks': ['sikkerheit-directory-index', 'sikkerheit-git-head', 'sikkerheit-docker-catalog']},
    ]
    config = {'hostUid': os.getuid() + 1, 'brokerDirectory': '/run/sikkerheit-broker', 'slots': 2, 'profiles': profiles}
    stop, ready = threading.Event(), threading.Event()
    failures = []

    def execute(_image, _broker, raw, **kwargs):
        worker = json.loads(raw)
        rows = [{'checkId': name, 'status': 'unsupported', 'reasonCode': 'unsupported', 'facts': None}
                for name in worker['checks']]
        kwargs['on_cleanup'](True)
        return {'result': {'schemaVersion': 'sikkerheit-transport-output-v1', 'checks': rows,
                           'unsupportedCapabilities': ['positive_only'] if worker['adapter'] == 'nuclei' else []}}

    def bind(listener):
        listener.bind(str(args.socket)); args.socket.chmod(0o660)
        return args.socket.stat().st_ino

    owner = SimpleNamespace(fd=1, current={}, directory=root, bind=bind)
    service = TransportService(config, key, owner, Slots([object(), object()]), execute)

    def serve():
        try: serve_transport(args.socket, service, owner, stop=stop, ready=ready)
        except BaseException as error: failures.append(type(error).__name__)

    server = threading.Thread(target=serve); server.start()
    try:
        if not ready.wait(3): raise ValueError('local_fixture_not_ready')
        print('ready', flush=True)
        if sys.stdin.readline() != 'stop\n': raise ValueError('local_fixture_control_closed')
    finally:
        stop.set(); server.join(16)
    if server.is_alive() or failures or args.socket.exists(): raise ValueError('local_fixture_cleanup_failed')
    print('clean', flush=True)


if __name__ == '__main__': main()
