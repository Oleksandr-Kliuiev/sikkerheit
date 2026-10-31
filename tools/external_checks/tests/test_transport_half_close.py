import errno
from pathlib import Path
import socket
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from transport_tunnel.stream import forward


class ShutdownEndpoint:
    """Real selectable sockets, with a deterministic OS close race at shutdown only."""
    def __init__(self, endpoint, error):
        self.endpoint, self.error, self.shutdown_calls = endpoint, error, 0
    def fileno(self): return self.endpoint.fileno()
    def setblocking(self, value): return self.endpoint.setblocking(value)
    def recv(self, maximum): return self.endpoint.recv(maximum)
    def send(self, data): return self.endpoint.send(data)
    def shutdown(self, how):
        self.shutdown_calls += 1
        raise OSError(self.error, 'synthetic_shutdown_race')


class HalfCloseRaceTests(unittest.TestCase):
    def invoke(self, error):
        with self.socket_pairs() as pairs:
            first, first_peer, second, second_peer = pairs
            first_peer.shutdown(socket.SHUT_WR); second_peer.shutdown(socket.SHUT_WR)
            wrapped_first, wrapped_second = ShutdownEndpoint(first, error), ShutdownEndpoint(second, error)
            deadline = time.monotonic() + 1
            def check():
                if time.monotonic() >= deadline: raise AssertionError('unbounded_half_close')
            forward(wrapped_first, wrapped_second, check=check,
                    consume=lambda size: self.fail('no_bytes_expected'), idle_seconds=.5)
            return wrapped_first.shutdown_calls, wrapped_second.shutdown_calls

    class socket_pairs:
        def __enter__(self):
            self.pairs = (*socket.socketpair(), *socket.socketpair()); return self.pairs
        def __exit__(self, *_):
            for endpoint in self.pairs: endpoint.close()

    def test_closed_or_broken_write_half_finishes_without_error_or_retry(self):
        for error in (errno.ENOTCONN, errno.EPIPE):
            with self.subTest(error=error): self.assertEqual((1, 1), self.invoke(error))

    def test_other_shutdown_socket_errors_are_not_suppressed(self):
        for error in (errno.EINVAL, errno.EBADF, errno.EACCES):
            with self.subTest(error=error), self.assertRaises(OSError) as captured: self.invoke(error)
            self.assertEqual(error, captured.exception.errno)


if __name__ == '__main__': unittest.main()
