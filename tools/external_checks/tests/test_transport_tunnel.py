"""Real TCP/Unix relay, byte/connection boundaries and authority failure without Docker or third parties."""
from contextlib import contextmanager
from pathlib import Path
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from transport_tunnel.broker import Broker, Endpoint, Limits
from transport_tunnel.relay import Relay
from transport_tunnel.stream import TunnelFailure


from transport_fixtures import Echo


class TunnelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sk-tunnel-', dir='/private/tmp' if Path('/private/tmp').is_dir() else '/tmp')
        self.addCleanup(self.temp.cleanup); self.directory = Path(self.temp.name); self.directory.chmod(0o700)
        self.path = self.directory / 'broker.sock'
        self.peer = Echo(); self.addCleanup(self.peer.close)
        self.allowed = True
        self.reservations = 0

    def reserve(self):
        self.reservations += 1
        return True

    @contextmanager
    def tunnel(self, limits=None, reserve=None):
        limits = limits or Limits()
        endpoint = Endpoint('127.0.0.1', self.peer.port, qualification_loopback=True)
        with Broker(self.path, endpoint, limits=limits, authorize=lambda: self.allowed,
                    reserve_connection=reserve or self.reserve) as broker:
            with Relay(str(self.path), limits=limits) as relay:
                yield broker, relay

    def connection(self, relay):
        result = socket.create_connection(('127.0.0.1', relay.port), timeout=2)
        result.settimeout(2)
        return result

    def exchange(self, relay, payload):
        with self.connection(relay) as client:
            client.sendall(payload); client.shutdown(socket.SHUT_WR)
            response = bytearray()
            while True:
                try: chunk = client.recv(8192)
                except ConnectionResetError: break
                if not chunk: break
                response.extend(chunk)
            return bytes(response)

    def wait_for(self, predicate):
        until = time.monotonic() + 2
        while not predicate():
            if time.monotonic() >= until: self.fail('bounded tunnel observation did not arrive')
            time.sleep(0.01)

    def test_full_duplex_backpressure_half_close_and_exact_cumulative_bytes(self):
        with self.tunnel() as (broker, relay):
            data = b'abcd' * 65536
            self.assertEqual(data, self.exchange(relay, data))
            self.wait_for(lambda: broker.snapshot()['active'] == 0)
            self.assertEqual(len(data) * 2, broker.snapshot()['bytes'])
            self.assertEqual(1, self.reservations)
            self.assertEqual(0, broker.snapshot()['errors'])
        self.assertFalse(self.path.exists())

    def test_payload_cannot_choose_another_host_or_port(self):
        second = Echo(b'other destination'); self.addCleanup(second.close)
        with self.tunnel() as (_, relay):
            payload = f'CONNECT 127.0.0.1:{second.port} HTTP/1.1\r\n\r\n'.encode()
            self.assertEqual(payload, self.exchange(relay, payload))
            self.assertEqual(0, second.count)

    def test_default_endpoint_rejects_nonpublic_mapped_scoped_and_shell_targets(self):
        for address in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', '::ffff:8.8.8.8',
                        'fe80::1%eth0', '203.0.113.1', 'example.com', '--proxy', '192.0.0.9',
                        '192.88.99.1', '2001:20::1', '2002:808:808::1', '3fff::1', '64:ff9b::a00:1'):
            with self.subTest(address=address), self.assertRaises(TunnelFailure): Endpoint(address, 443)
        with self.assertRaises(TunnelFailure): Endpoint('10.0.0.1', 443, qualification_loopback=True)
        self.assertEqual('1.1.1.1', Endpoint('1.1.1.1', 443).address)
        self.assertEqual('2001:4860:4860::8888', Endpoint('2001:4860:4860::8888', 443).address)

    def test_deadline_and_connection_limits_cannot_be_disabled(self):
        for options in ({'duration_seconds': 91}, {'duration_seconds': float('nan')}, {'concurrent': 5},
                        {'connections': 0}, {'total_bytes': True}, {'idle_seconds': 6}):
            with self.subTest(options=options), self.assertRaises(TunnelFailure): Limits(**options)

    def test_missing_authority_is_rejected_before_socket_creation(self):
        with self.assertRaises(TunnelFailure):
            Broker(self.path, Endpoint('1.1.1.1', 443), limits=Limits(), authorize=None, reserve_connection=self.reserve)
        self.assertFalse(self.path.exists())

    def test_revocation_closes_active_connection_and_disallows_new_effects(self):
        with self.tunnel() as (broker, relay), self.connection(relay) as client:
            self.wait_for(lambda: broker.snapshot()['connected'] == 1)
            self.allowed = False
            self.wait_for(lambda: broker.snapshot()['active'] == 0)
            self.assertEqual(b'', client.recv(1))
            self.assertEqual(1, self.peer.count)

    def test_failed_reservation_opens_no_tcp_connection(self):
        with self.tunnel(reserve=lambda: False) as (broker, relay):
            self.assertEqual(b'', self.exchange(relay, b'not allowed'))
            self.wait_for(lambda: broker.snapshot()['active'] == 0)
            self.assertEqual(0, self.peer.count)
            self.assertEqual(0, broker.snapshot()['connected'])

    def test_authority_exception_is_fail_closed_and_not_reflected(self):
        def denied(): raise RuntimeError('PRIVATE_AUTHORITY_ERROR')
        with self.assertRaisesRegex(TunnelFailure, '^authority_denied$'):
            with Broker(self.path, Endpoint('1.1.1.1', 443), limits=Limits(),
                        authorize=denied, reserve_connection=self.reserve): pass
        self.assertFalse(self.path.exists())

    def test_job_connection_budget_is_not_reset_after_successful_connection(self):
        with self.tunnel(Limits(connections=1)) as (broker, relay):
            self.assertEqual(b'one', self.exchange(relay, b'one'))
            self.wait_for(lambda: broker.snapshot()['active'] == 0)
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(1); client.connect(str(self.path))
                self.assertEqual(b'', client.recv(1))
            self.assertEqual(1, self.reservations)
            self.assertEqual(1, broker.snapshot()['connected'])

    def test_byte_limit_and_real_idle_timeout_close_connection(self):
        for limit in (Limits(connection_bytes=4), Limits(total_bytes=4)):
            with self.tunnel(limit) as (broker, relay):
                self.assertEqual(b'', self.exchange(relay, b'too many bytes'))
                self.wait_for(lambda: broker.snapshot()['active'] == 0)
                self.assertLessEqual(broker.snapshot()['bytes'], 4)
        with self.tunnel(Limits(idle_seconds=0.15)) as (broker, relay), self.connection(relay) as client:
            self.wait_for(lambda: broker.snapshot()['connected'] == 1)
            self.assertEqual(b'', client.recv(1))

    def test_concurrency_limit_rejects_second_connection_before_remote_effect(self):
        with self.tunnel(Limits(concurrent=1)) as (broker, _), socket.socket(socket.AF_UNIX) as first:
            first.connect(str(self.path)); self.wait_for(lambda: broker.snapshot()['connected'] == 1)
            with socket.socket(socket.AF_UNIX) as second:
                second.settimeout(1); second.connect(str(self.path)); self.assertEqual(b'', second.recv(1))
            self.assertEqual(1, self.peer.count)
            self.assertEqual(1, self.reservations)

    def test_global_deadline_does_not_refresh_on_new_connection(self):
        began = time.monotonic()
        with self.tunnel(Limits(duration_seconds=0.3, idle_seconds=2)) as (broker, relay):
            self.assertEqual(b'one', self.exchange(relay, b'one'))
            time.sleep(0.1)
            with self.connection(relay) as client:
                self.wait_for(lambda: broker.snapshot()['connected'] == 2)
                self.assertEqual(b'', client.recv(1))
                self.assertLess(time.monotonic() - began, 0.7)
                self.wait_for(broker.stopped.is_set)

    def test_private_socket_mode_and_refusal_to_unlink_foreign_replacement(self):
        endpoint = Endpoint('127.0.0.1', self.peer.port, qualification_loopback=True)
        with Broker(self.path, endpoint, limits=Limits(), authorize=lambda: True,
                    reserve_connection=self.reserve, container_socket=True):
            self.assertEqual(0o666, self.path.stat().st_mode & 0o777)
            self.path.unlink()
            with socket.socket(socket.AF_UNIX) as foreign:
                foreign.bind(str(self.path)); identity = self.path.stat().st_ino
                # Close broker while the replacement is still bound: inode mismatch must preserve it.
                # The context closes after this block as well, which must remain idempotent.
                pass
        self.assertEqual(identity, self.path.stat().st_ino)
        self.path.unlink()

    def test_public_parent_symlink_and_preexisting_path_are_not_taken_over(self):
        self.directory.chmod(0o755)
        with self.assertRaises(TunnelFailure):
            with self.tunnel(): pass
        self.directory.chmod(0o700)
        self.path.symlink_to(self.directory / 'absent')
        with self.assertRaises(TunnelFailure):
            with self.tunnel(): pass
        self.assertTrue(self.path.is_symlink())
