"""Authentication, replay, filesystem and real Unix framing. The executor is a deterministic no-network fixture."""
import base64
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from normalizer_protocol import (REQUEST, RECEIPT, MAXIMUM, ProtocolFailure, encode, digest, signature, receive, send)
from normalizer_service import Normalizer, configuration, private_file, require_rootless, serve

KEY = bytes(range(32))  # Public synthetic fixture, never a deployment credential.
IMAGE = 'sha256:' + 'a' * 64
INPUT = encode({'schemaVersion': 'sikkerheit-checkdmarc-input-v1', 'domain': 'example.test',
                'checks': ['spf'], 'dns': [], 'mtaStsPolicy': None})
OUTPUT = encode({'schemaVersion': 'sikkerheit-checkdmarc-output-v1', 'state': 'needs_input',
                 'queries': [{'name': 'example.test', 'type': 'TXT'}], 'needsPolicy': False, 'checks': []})
CONFIG = {'schemaVersion': 'sikkerheit-normalizer-config-v1', 'mode': 'qualification', 'images': [IMAGE]}


def request(data=INPUT, now=1000, key=KEY, image=IMAGE):
    nonce, expires, sha = str(uuid.uuid4()), now + 30, digest(data)
    binding='c'*64
    return {'protocol': REQUEST, 'requestId': nonce, 'expiresAt': expires, 'imageId': image, 'executionBinding': binding, 'inputSha256': sha,
            'input': base64.b64encode(data).decode(), 'signature': signature(key, (REQUEST, nonce, expires, image, binding, sha))}


class Authentication(unittest.TestCase):
    def setUp(self):
        self.calls = []
        def execute(image, data, timeout, owner):
            self.assertEqual(32, len(owner))
            self.calls.append((image, data, timeout)); return {'code': 0, 'stdout': OUTPUT, 'stderr': b''}
        self.normalizer = Normalizer(CONFIG, KEY, execute)

    def test_receipt_binds_exact_request_image_output_and_qualification_mode(self):
        raw = encode(request()); reply = json.loads(self.normalizer.handle(raw, now=1000))
        self.assertEqual([(IMAGE, INPUT, 15)], self.calls)
        self.assertEqual(digest(raw), reply['requestSha256']); self.assertEqual(digest(OUTPUT), reply['outputSha256'])
        self.assertEqual(OUTPUT, base64.b64decode(reply['output'])); self.assertEqual(IMAGE, reply['imageId'])
        fields = (RECEIPT, reply['requestId'], reply['requestSha256'], IMAGE, 'c'*64, reply['outputSha256'], 'qualification')
        self.assertEqual(signature(KEY, fields), reply['signature'])
        self.assertNotIn('domain', reply); self.assertNotIn('key', reply)

    def test_every_signed_field_and_payload_are_tamper_evident_before_execution(self):
        for field, replacement in (('protocol', 'wrong'), ('requestId', str(uuid.uuid4())), ('expiresAt', 1029),
                                   ('imageId', 'sha256:' + 'b' * 64), ('inputSha256', 'b' * 64),
                                   ('executionBinding', 'b'*64),
                                   ('input', base64.b64encode(b'{}').decode()), ('signature', '0' * 64)):
            with self.subTest(field=field):
                value = request(); value[field] = replacement
                with self.assertRaises(ProtocolFailure):
                    self.normalizer.handle(encode(value), now=1000)
        self.assertEqual([], self.calls)

    def test_another_key_cannot_execute_the_approved_image(self):
        with self.assertRaises(ProtocolFailure):
            self.normalizer.handle(encode(request(key=bytes(32))), now=1000)
        self.assertEqual([], self.calls)

    def test_expired_future_and_noninteger_expiry_are_rejected(self):
        for expiry in (1000, 999, 1031, True, '1030'):
            value = request(); value['expiresAt'] = expiry
            with self.subTest(expiry=expiry), self.assertRaises(ProtocolFailure):
                self.normalizer.handle(encode(value), now=1000)
        self.assertEqual([], self.calls)

    def test_duplicate_id_is_consumed_once_and_expires_from_the_bounded_replay_window(self):
        value = request(); self.normalizer.handle(encode(value), now=1000)
        with self.assertRaisesRegex(ProtocolFailure, 'replayed_request'):
            self.normalizer.handle(encode(value), now=1000)
        self.normalizer.handle(encode(request(now=1031)), now=1031)
        self.assertEqual(1, len(self.normalizer.seen)); self.assertEqual(2, len(self.calls))

    def test_replay_capacity_fails_closed_without_evicting_valid_nonces(self):
        self.normalizer.seen = {str(i): 1030 for i in range(1024)}
        with self.assertRaisesRegex(ProtocolFailure, 'request_capacity'):
            self.normalizer.handle(encode(request()), now=1000)
        self.assertEqual([], self.calls); self.assertEqual(1024, len(self.normalizer.seen))

    def test_unknown_fields_duplicate_properties_and_invalid_nested_input_are_rejected(self):
        extra = request(); extra['command'] = ['sh', '-c', 'echo forbidden']
        duplicate = encode(request()).replace(b'{', b'{"protocol":"duplicate",', 1)
        for raw in (encode(extra), duplicate, encode(request(data=b'{}')), encode(request(data=b'[' * 50)),
                    encode(request(data=INPUT.replace(b'example.test', b'credential:secret@example.test')))):
            with self.subTest(raw=raw[:30]), self.assertRaises(ProtocolFailure) as error:
                self.normalizer.handle(raw, now=1000)
            self.assertNotIn('secret', str(error.exception))
        self.assertEqual([], self.calls)

    def test_arbitrary_child_output_stderr_and_nonzero_exit_are_not_signed_receipts(self):
        for result in ({'code': 3, 'stdout': OUTPUT, 'stderr': b''},
                       {'code': 0, 'stdout': OUTPUT, 'stderr': b'raw secret'},
                       {'code': 0, 'stdout': b'{"raw":"secret"}', 'stderr': b''}):
            normalizer = Normalizer(CONFIG, KEY, lambda *_, **__: result)
            value = encode(request())
            with self.subTest(result=result), self.assertRaises(ProtocolFailure):
                normalizer.handle(value, now=1000)
            self.assertEqual(1, len(normalizer.seen))


class PrivateFiles(unittest.TestCase):
    def test_key_must_be_private_regular_file_without_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'key'; path.write_bytes(KEY); path.chmod(0o600)
            self.assertEqual(KEY, private_file(path))
            path.chmod(0o640)
            with self.assertRaises(ProtocolFailure):
                private_file(path)
            path.chmod(0o600); link = Path(directory) / 'link'; link.symlink_to(path)
            with self.assertRaises(OSError):
                private_file(link)

    def test_qualification_config_cannot_silently_become_managed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.json'; path.write_bytes(encode(CONFIG)); path.chmod(0o600)
            self.assertEqual(CONFIG, configuration(path, qualification=True))
            with self.assertRaises(ProtocolFailure):
                configuration(path, qualification=False)
            for images in (['latest'], [IMAGE, IMAGE], [], [IMAGE] * 5):
                path.write_bytes(encode({**CONFIG, 'images': images}))
                with self.subTest(images=images), self.assertRaises(ProtocolFailure):
                    configuration(path, qualification=True)

    def test_managed_startup_refuses_non_linux_root_or_remote_docker(self):
        for platform, uid, endpoint in (('darwin', 501, 'unix:///tmp/docker.sock'),
                                        ('linux', 0, 'unix:///tmp/docker.sock'), ('linux', 1000, 'tcp://server:2375')):
            with patch('normalizer_service.sys.platform', platform), patch('normalizer_service.os.getuid', return_value=uid), \
                    patch.dict(os.environ, {'DOCKER_HOST': endpoint}), self.assertRaises(ProtocolFailure):
                require_rootless()

    def test_managed_startup_requires_owned_socket_and_rootless_daemon(self):
        info = type('Stat', (), {'st_mode': stat.S_IFSOCK | 0o600, 'st_uid': 1000})()
        with patch('normalizer_service.sys.platform', 'linux'), patch('normalizer_service.os.getuid', return_value=1000), \
                patch('normalizer_service.os.lstat', return_value=info), patch.dict(os.environ, {'DOCKER_HOST': 'unix:///run/user/1000/docker.sock'}):
            with patch('normalizer_service.docker', return_value=encode({'OSType': 'linux', 'SecurityOptions': ['name=seccomp']})), \
                    self.assertRaises(ProtocolFailure):
                require_rootless()
            with patch('normalizer_service.docker', return_value=encode({'OSType': 'linux', 'SecurityOptions': ['name=rootless']})):
                require_rootless()


class UnixFrames(unittest.TestCase):
    def test_real_unix_socket_serves_authenticated_request_and_returns_static_rejection(self):
        with tempfile.TemporaryDirectory(prefix='sk-norm-', dir='/private/tmp' if Path('/private/tmp').is_dir() else '/tmp') as directory:
            path = Path(directory) / 'runner.sock'; stop = threading.Event(); ready = threading.Event()
            normalizer = Normalizer(CONFIG, KEY, lambda *_, **__: {'code': 0, 'stdout': OUTPUT, 'stderr': b''})
            worker = threading.Thread(target=serve, args=(path, normalizer, stop, ready), daemon=True); worker.start()
            try:
                self.assertTrue(ready.wait(2)); self.assertEqual(0o660, stat.S_IMODE(path.stat().st_mode))
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(2); client.connect(str(path)); send(client, encode(request(now=int(time.time()))))
                    reply = json.loads(receive(client, time.monotonic() + 2)); self.assertEqual(RECEIPT, reply['protocol'])
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(2); client.connect(str(path)); send(client, b'{"credential":"sensitive-fixture"}')
                    reply = receive(client, time.monotonic() + 2)
                    self.assertEqual({'protocol': 'sikkerheit-normalizer-error-v1', 'code': 'rejected'}, json.loads(reply))
                    self.assertNotIn(b'sensitive', reply)
            finally:
                stop.set(); worker.join(3)
            self.assertFalse(worker.is_alive()); self.assertFalse(path.exists())

    def test_oversized_or_truncated_frame_is_rejected_without_allocating_its_claimed_size(self):
        for frame in (struct.pack('!I', MAXIMUM + 1), struct.pack('!I', 0), struct.pack('!I', 100) + b'{}'):
            with self.subTest(frame=frame[:4]):
                left, right = socket.socketpair()
                with left, right:
                    left.sendall(frame); left.shutdown(socket.SHUT_WR)
                    with self.assertRaises(ProtocolFailure):
                        receive(right, time.monotonic() + 1)

    def test_existing_socket_path_is_not_deleted_or_replaced(self):
        with tempfile.TemporaryDirectory(prefix='sk-norm-', dir='/private/tmp' if Path('/private/tmp').is_dir() else '/tmp') as directory:
            path = Path(directory) / 'runner.sock'; path.write_text('unrelated')
            with self.assertRaises(OSError):
                serve(path, None)
            self.assertEqual('unrelated', path.read_text())


if __name__ == '__main__':
    unittest.main()
