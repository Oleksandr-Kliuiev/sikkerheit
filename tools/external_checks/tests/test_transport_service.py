import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from normalizer_protocol import ProtocolFailure, decode, digest, encode, signature
from transport_service import REQUEST, RECEIPT, TransportService, unpack
from transport_replays import consume
from transport_worker import request as worker_request
from transport_slots import Slots, Grant
from transport_admission import REQUEST as ADMISSION_REQUEST

KEY = bytes(range(1, 33))
IMAGE = 'sha256:' + 'a' * 64
BINDING = 'b' * 64


def config():
    return {'hostUid': os.getuid() + 1, 'brokerDirectory': '/run/sikkerheit-broker', 'slots': 2,
            'profiles': [{'adapter': 'ssh-audit', 'imageId': IMAGE, 'checks': ['ssh_algorithms']}]}


def envelope(now, change=None, binding=BINDING, grant=None):
    grant = grant or Grant('e' * 64, IMAGE, 'f' * 64, now + 10, time.monotonic() + 10, 0)
    worker = {'schemaVersion': 'sikkerheit-transport-input-v1', 'adapter': 'ssh-audit', 'host': 'example.invalid',
              'service': 'ssh', 'checks': ['ssh_algorithms'], 'brokerSocket': '/run/sikkerheit-broker/' + 'c' * 32 + '.sock'}
    if change: worker.update(change)
    raw = encode(worker)
    value = {'protocol': REQUEST, 'requestId': str(uuid.uuid4()), 'expiresAt': now + 80, 'imageId': IMAGE,
             'executionBinding': binding, 'inputSha256': digest(raw), 'input': base64.b64encode(raw).decode()}
    value.update({'admissionBinding': grant.binding, 'admissionToken': grant.token})
    value['signature'] = signature(KEY, (REQUEST, value['requestId'], value['expiresAt'], IMAGE, binding,
                                        grant.binding, grant.token, value['inputSha256']))
    return encode(value)


class ManagedTransportServiceTests(unittest.TestCase):
    def test_exact_authenticated_capability_becomes_only_a_fixed_worker_request(self):
        now = int(time.time())
        request, path, raw = unpack(envelope(now), KEY, config(), now)
        worker = json.loads(raw)
        self.assertNotIn('brokerSocket', worker)
        self.assertNotIn('signature', worker)
        self.assertNotIn('port', worker)
        self.assertEqual('/run/sikkerheit-broker/' + 'c' * 32 + '.sock', str(path))
        self.assertEqual('ssh-audit', worker_request(raw)['adapter'])

    def test_foreign_paths_profiles_commands_and_inline_capabilities_are_refused(self):
        now = int(time.time())
        for change in ({'brokerSocket': '/var/run/docker.sock'}, {'brokerSocket': '/run/sikkerheit-broker/../other.sock'},
                       {'adapter': 'testssl'}, {'checks': ['unknown']}, {'service': 'http'}, {'command': 'whoami'},
                       {'checks': ['ssh_algorithms', 'ssh_algorithms']}):
            with self.subTest(change=change), self.assertRaises((ProtocolFailure, ValueError)):
                unpack(envelope(now, change), KEY, config(), now)

    def test_authentication_expiry_and_protocol_are_checked_before_execution(self):
        now = int(time.time())
        for name, replacement in [('signature', '0' * 64), ('expiresAt', now), ('expiresAt', now + 91),
                                  ('imageId', 'sha256:' + 'd' * 64), ('protocol', 'sikkerheit-dns-normalize-request-v1')]:
            value = json.loads(envelope(now)); value[name] = replacement
            with self.subTest(name=name, replacement=replacement), self.assertRaises(ProtocolFailure):
                unpack(encode(value), KEY, config(), now)

    def test_result_receipt_binds_exact_request_and_no_raw_scanner_fields(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as directory:
            owner = SimpleNamespace(fd=1, current={}, directory=Path(directory))
            called = []
            def executor(image, broker, data, **kwargs):
                called.append((image, broker, data, kwargs))
                kwargs['on_cleanup'](True)
                return {'result': {'schemaVersion': 'sikkerheit-transport-output-v1', 'checks': [], 'unsupportedCapabilities': []}}
            slots = Slots([object(), object()]); grant = slots.reserve(IMAGE, 'f' * 64)
            service = TransportService(config(), KEY, owner, slots, executor)
            raw = envelope(now, grant=grant); result = json.loads(service.handle(raw, now))
            self.assertEqual(RECEIPT, result['protocol'])
            self.assertEqual(digest(raw), result['requestSha256'])
            self.assertEqual('managed', result['executionMode'])
            self.assertEqual(BINDING, result['executionBinding'])
            self.assertEqual(config()['hostUid'], called[0][3]['broker_uid'])
            self.assertIs(slots.owners[0], called[0][3]['owner'])
            self.assertNotIn(KEY.hex(), encode(result).decode())

    def test_lease_binding_is_consumed_durably_even_after_failure_and_restart(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as directory:
            owner = SimpleNamespace(fd=1, current={}, directory=Path(directory))
            def fail(*_args, **kwargs):
                kwargs['on_cleanup'](True)
                raise ValueError('synthetic failure')
            slots = Slots([object(), object()]); grant = slots.reserve(IMAGE, 'f' * 64)
            with self.assertRaises(ValueError): TransportService(config(), KEY, owner, slots, fail).handle(envelope(now, grant=grant), now)
            slots = Slots([object(), object()]); grant = slots.reserve(IMAGE, 'f' * 64)
            with self.assertRaisesRegex(ProtocolFailure, 'replayed_transport_request'):
                TransportService(config(), KEY, owner, slots, fail).handle(envelope(now, grant=grant), now)
            consume(owner, 'd' * 64, now + 80, now)
            self.assertEqual(2, len(json.loads((Path(directory) / 'requests.json').read_text())['bindings']))

    def test_replay_ledger_symlinks_bad_schema_and_clock_drift_are_fail_closed(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as directory:
            owner = SimpleNamespace(fd=1, current={}, directory=Path(directory))
            ledger = Path(directory) / 'requests.json'
            ledger.write_text('{}'); ledger.chmod(0o600)
            with self.assertRaises(ProtocolFailure): consume(owner, BINDING, now + 80, now)
            ledger.write_text(json.dumps({'schemaVersion': 'sikkerheit-transport-replays-v1', 'bindings': {BINDING: now + 91}}))
            with self.assertRaises(ProtocolFailure): consume(owner, 'd' * 64, now + 80, now)
            ledger.unlink(); target = Path(directory) / 'other'; target.write_text('private')
            ledger.symlink_to(target)
            with self.assertRaises((ProtocolFailure, OSError)): consume(owner, BINDING, now + 80, now)
            self.assertEqual('private', target.read_text())


if __name__ == '__main__': unittest.main()
