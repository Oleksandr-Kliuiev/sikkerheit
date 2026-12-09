import base64
import json
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from normalizer_protocol import ProtocolFailure, encode
from nuclei_adapter import managed_worker
from nuclei_adapter.registry import InvalidNucleiInput, load
from transport_service import unpack, validate_worker
from test_transport_service import KEY, config, envelope


class ManagedNucleiTests(unittest.TestCase):
    def worker(self):
        return {'schemaVersion': 'sikkerheit-transport-worker-v1', 'adapter': 'nuclei',
                'host': 'web.example.invalid', 'service': 'https', 'port': 8443,
                'checks': [entry['id'] for entry in load()['templates']]}

    def test_closed_worker_validates_port_target_and_reviewed_subset_before_any_execution(self):
        value = self.worker()
        parsed = managed_worker.request(encode(value))
        self.assertEqual({'host': value['host'], 'service': 'https', 'port': 8443}, parsed['target'])
        self.assertEqual(value['checks'], parsed['checks'])
        for change in ({'port': None}, {'port': True}, {'port': 0}, {'port': 65536}, {'service': 'ssh'},
                       {'host': '127.0.0.1'}, {'checks': ['git-config']}, {'headers': {'Authorization': 'secret'}},
                       {'checks': [value['checks'][0], value['checks'][0]]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                managed_worker.request(encode({**value, **change}))
        del value['port']
        with self.assertRaises(InvalidNucleiInput): managed_worker.request(encode(value))

    def test_kernel_guard_is_required_and_generic_output_preserves_only_minimized_facts(self):
        parsed = managed_worker.request(encode(self.worker()))
        rows = [{'checkId': parsed['checks'][0], 'status': 'observed', 'reasonCode': None,
                 'facts': {'matched': False, 'evidenceKind': 'response'}}]
        fake = lambda _value: {'checks': rows, 'raw': 'SYNTHETIC_SECRET', 'coverage': 'answered_negative'}
        status = 'CapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n'
        with patch.object(managed_worker.os, 'getuid', return_value=65532), \
                patch.object(managed_worker.Path, 'read_text', return_value=status):
            result = managed_worker.execute(parsed, executor=fake)
            self.assertEqual({'schemaVersion': 'sikkerheit-transport-output-v1', 'checks': rows,
                              'unsupportedCapabilities': []}, result)
            self.assertNotIn('SYNTHETIC_SECRET', encode(result).decode())
        with patch.object(managed_worker.os, 'getuid', return_value=0):
            with self.assertRaises(InvalidNucleiInput): managed_worker.execute(parsed, executor=fake)
        for invalid in (status.replace('0000000000000000', '0000000000000001'),
                        status.replace('NoNewPrivs:\t1', 'NoNewPrivs:\t0'), status.replace('Seccomp:\t2', 'Seccomp:\t0')):
            with patch.object(managed_worker.os, 'getuid', return_value=65532), \
                    patch.object(managed_worker.Path, 'read_text', return_value=invalid):
                with self.assertRaises(InvalidNucleiInput): managed_worker.execute(parsed, executor=fake)

    def test_signed_port_is_bound_to_image_profile_and_not_an_arbitrary_destination_capability(self):
        now = int(time.time()); worker = self.worker()
        cfg = config(); cfg['profiles'][0].update(adapter='nuclei', checks=worker['checks'])
        change = {key: value for key, value in worker.items() if key != 'schemaVersion'}
        raw = envelope(now, change)
        _, path, data = unpack(raw, KEY, cfg, now)
        self.assertEqual(worker, json.loads(data)); self.assertEqual(8443, validate_worker(worker)['target']['port'])
        # Even re-signed foreign worker shapes/targets are rejected before Docker execution.
        for delta in ({'port': 0}, {'port': True}, {'service': 'tls'}, {'checks': ['git-config']},
                      {'adapter': 'ssh-audit'}, {'host': '127.0.0.1'}, {'command': 'whoami'}):
            with self.subTest(delta=delta), self.assertRaises((ValueError, ProtocolFailure)):
                unpack(envelope(now, {**change, **delta}), KEY, cfg, now)
        tampered = json.loads(raw); body = json.loads(base64.b64decode(tampered['input']))
        body['port'] = 443; tampered['input'] = base64.b64encode(encode(body)).decode()
        with self.assertRaises(ProtocolFailure): unpack(encode(tampered), KEY, cfg, now)
        with self.assertRaises(ProtocolFailure): unpack(envelope(now, {'port': 22}), KEY, config(), now)


if __name__ == '__main__': unittest.main()
