"""Real local Unix framing and concurrent admission, with a synthetic cancellable executor."""
import base64
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from normalizer_protocol import ProtocolFailure, digest, encode, receive, send, signature
import transport_admission as admission
from transport_service import REQUEST, RECEIPT, TransportService, serve_transport
from transport_slots import Slots

KEY = bytes(range(1, 33))
IMAGE = 'sha256:' + 'a' * 64


def admission_request(operation, binding, token=None):
    request_id, expiry = str(uuid.uuid4()), int(time.time()) + 5
    fields = (admission.REQUEST, request_id, operation, expiry, IMAGE, binding, token or '-')
    return encode(dict(protocol=admission.REQUEST, requestId=request_id, operation=operation, expiresAt=expiry,
                       imageId=IMAGE, admissionBinding=binding, token=token, signature=signature(KEY, fields)))


def execution_request(binding, token):
    worker = encode(dict(schemaVersion='sikkerheit-transport-input-v1', adapter='ssh-audit', host='example.invalid',
        service='ssh', checks=['ssh_algorithms'], brokerSocket='/run/sikkerheit-broker/' + 'c' * 32 + '.sock'))
    request_id, expiry = str(uuid.uuid4()), int(time.time()) + 80
    fields = (REQUEST, request_id, expiry, IMAGE, binding, binding, token, digest(worker))
    return encode(dict(protocol=REQUEST, requestId=request_id, expiresAt=expiry, imageId=IMAGE,
        executionBinding=binding, admissionBinding=binding, admissionToken=token, inputSha256=digest(worker),
        input=base64.b64encode(worker).decode(), signature=signature(KEY, fields)))


class TransportSocketTests(unittest.TestCase):
    def test_two_actual_socket_executions_leave_control_capacity_and_cancel_only_the_granted_slot(self):
        with tempfile.TemporaryDirectory(prefix='sktr-', dir='/tmp') as directory:
            root = Path(directory); path = root / 'runner.sock'
            stop, ready, finish = threading.Event(), threading.Event(), threading.Event()
            entered = [threading.Event(), threading.Event()]
            cleaned = [threading.Event(), threading.Event()]
            owners = [object(), object()]
            failures = []

            def executor(_image, _broker, _worker, **kwargs):
                index = owners.index(kwargs['owner']); entered[index].set()
                try:
                    until = time.monotonic() + 5
                    while not finish.wait(.01):
                        if kwargs['cancelled'](): raise ProtocolFailure('synthetic_cancelled')
                        if time.monotonic() > until: raise ProtocolFailure('synthetic_test_timeout')
                    return {'result': {'schemaVersion': 'sikkerheit-transport-output-v1', 'checks': [],
                                       'unsupportedCapabilities': []}}
                finally:
                    kwargs['on_cleanup'](True); cleaned[index].set()

            def bind(listener):
                listener.bind(str(path)); path.chmod(0o660); return path.stat().st_ino

            config = {'hostUid': os.getuid() + 1, 'brokerDirectory': '/run/sikkerheit-broker', 'slots': 2,
                      'profiles': [{'adapter': 'ssh-audit', 'imageId': IMAGE, 'checks': ['ssh_algorithms']}]}
            owner = SimpleNamespace(fd=1, current={}, directory=root, bind=bind)
            slots = Slots(owners); service = TransportService(config, KEY, owner, slots, executor)

            def serve():
                try: serve_transport(path, service, owner, stop=stop, ready=ready)
                except BaseException as error: failures.append(error)

            def rpc(raw):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                    connection.settimeout(6); connection.connect(str(path)); send(connection, raw)
                    return json.loads(receive(connection, time.monotonic() + 6))

            server = threading.Thread(target=serve); server.start()
            clients, results = [], {}
            try:
                self.assertTrue(ready.wait(2), repr(failures))
                grants = [rpc(admission_request('admit', character * 64)) for character in ('b', 'd')]
                self.assertTrue(all(g['status'] == 'granted' and g['capacity'] == 2 for g in grants))

                def execute(index):
                    results[index] = rpc(execution_request(('b' if index == 0 else 'd') * 64, grants[index]['token']))

                for index in range(2):
                    client = threading.Thread(target=execute, args=(index,)); clients.append(client); client.start()
                self.assertTrue(all(event.wait(2) for event in entered))
                self.assertEqual({'capacity': 2, 'pending': 0, 'running': 2, 'quarantined': 0}, slots.snapshot())
                busy = rpc(admission_request('admit', 'e' * 64))
                self.assertEqual('busy', busy['status']); self.assertIsNone(busy['token'])
                released = rpc(admission_request('release', 'b' * 64, grants[0]['token']))
                self.assertEqual('cancelling', released['status'])
                self.assertTrue(cleaned[0].wait(2)); clients[0].join(2)
                self.assertFalse(cleaned[1].is_set())
                self.assertEqual('sikkerheit-transport-error-v2', results[0]['protocol'])
                retried = rpc(admission_request('admit', 'e' * 64))
                self.assertEqual('granted', retried['status'])
                self.assertEqual('released', rpc(admission_request('release', 'e' * 64, retried['token']))['status'])
                finish.set(); clients[1].join(2)
                self.assertEqual(RECEIPT, results[1]['protocol'])
                self.assertEqual(digest(grants[1]['token'].encode()), results[1]['grantTokenSha256'])
                self.assertEqual({'capacity': 2, 'pending': 0, 'running': 0, 'quarantined': 0}, slots.snapshot())
            finally:
                finish.set(); stop.set()
                for client in clients: client.join(7)
                server.join(16)
            self.assertFalse(server.is_alive()); self.assertFalse(any(client.is_alive() for client in clients))
            self.assertEqual([], failures); self.assertFalse(path.exists())


if __name__ == '__main__': unittest.main()
