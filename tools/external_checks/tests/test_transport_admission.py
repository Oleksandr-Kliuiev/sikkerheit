import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from normalizer_protocol import encode, signature, ProtocolFailure
from transport_admission import REQUEST, unpack
from transport_service import TransportService
from transport_slots import Slots

KEY = bytes(range(1, 33))
IMAGE = 'sha256:' + 'a' * 64
BINDING = 'b' * 64


def request(operation='admit', token=None, binding=BINDING):
    value = {'protocol': REQUEST, 'requestId': str(uuid.uuid4()), 'expiresAt': int(time.time()) + 5,
             'operation': operation, 'imageId': IMAGE, 'admissionBinding': binding, 'token': token}
    value['signature'] = signature(KEY, (REQUEST, value['requestId'], operation, value['expiresAt'], IMAGE, binding, token or '-'))
    return value


class AdmissionTests(unittest.TestCase):
    def test_authentication_deadline_operation_and_token_are_closed_before_slot_effects(self):
        good = request(); self.assertEqual(good, unpack(encode(good), KEY, [IMAGE]))
        for change in ({'signature': '0' * 64}, {'expiresAt': int(time.time())}, {'expiresAt': int(time.time()) + 6},
                       {'operation': 'shell'}, {'imageId': 'latest'}, {'admissionBinding': 'foreign'}, {'token': 'e' * 64}):
            value = {**good, **change}
            with self.subTest(change=change), self.assertRaises(ProtocolFailure): unpack(encode(value), KEY, [IMAGE])

    def test_two_grants_and_busy_do_not_start_an_executor_and_replay_cannot_extend_the_grant(self):
        with tempfile.TemporaryDirectory() as directory:
            owner = SimpleNamespace(fd=1, current={}, directory=Path(directory))
            slots = Slots([object(), object()]); executed = []
            config = {'slots': 2, 'profiles': [{'imageId': IMAGE}]}
            service = TransportService(config, KEY, owner, slots, lambda *_args, **_kwargs: executed.append(True))
            first = json.loads(service.handle(encode(request())))
            repeated = json.loads(service.handle(encode(request())))
            second = json.loads(service.handle(encode(request(binding='c' * 64))))
            busy = json.loads(service.handle(encode(request(binding='d' * 64))))
            self.assertEqual('granted', first['status']); self.assertEqual('busy', busy['status'])
            self.assertEqual(first['token'], repeated['token']); self.assertEqual(first['grantExpiresAt'], repeated['grantExpiresAt'])
            self.assertNotEqual(first['token'], second['token']); self.assertIsNone(busy['token'])
            self.assertFalse(executed); self.assertEqual(0, slots.snapshot()['running'])
            released = json.loads(service.handle(encode(request('release', first['token']))))
            self.assertEqual('released', released['status'])
            third = json.loads(service.handle(encode(request(binding='d' * 64))))
            self.assertEqual('granted', third['status'])

    def test_wrong_binding_cannot_release_or_consume_another_pending_grant(self):
        with tempfile.TemporaryDirectory() as directory:
            slots = Slots([object(), object()]); owner = SimpleNamespace(fd=1, current={}, directory=Path(directory))
            service = TransportService({'slots': 2, 'profiles': [{'imageId': IMAGE}]}, KEY, owner, slots)
            grant = json.loads(service.handle(encode(request())))
            with self.assertRaises(ProtocolFailure): service.handle(encode(request('release', grant['token'], 'c' * 64)))
            self.assertEqual(1, slots.snapshot()['pending'])

    def test_unsigned_busy_and_legacy_execution_protocol_cannot_authorize_work(self):
        with tempfile.TemporaryDirectory() as directory:
            slots = Slots([object(), object()]); owner = SimpleNamespace(fd=1, current={}, directory=Path(directory))
            service = TransportService({'slots': 2, 'profiles': [{'imageId': IMAGE}]}, KEY, owner, slots)
            for value in ({'protocol': 'sikkerheit-transport-request-v1'}, {'protocol': REQUEST, 'status': 'busy'}):
                with self.assertRaises(ProtocolFailure): service.handle(encode(value))
            self.assertEqual(0, slots.snapshot()['pending'])


if __name__ == '__main__': unittest.main()
