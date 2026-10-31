"""Network-none container relay: fixed loopback TCP listener to a single mounted Unix capability."""
import socket
import threading
import time

from transport_tunnel.broker import Limits
from transport_tunnel.stream import TunnelFailure, forward


class Relay:
    def __init__(self, path, *, limits, port=0):
        if not isinstance(path, str) or not path.startswith('/') or '\x00' in path \
                or not isinstance(limits, Limits) or type(port) is not int or not 0 <= port <= 65535:
            raise TunnelFailure('invalid_relay')
        self.path, self.limits, self.port = path, limits, port
        self.deadline = time.monotonic() + limits.duration_seconds
        self.stopped = threading.Event()
        self.slots = threading.BoundedSemaphore(limits.concurrent)
        self.children = []
        self.listener = None

    def check(self):
        if self.stopped.is_set() or time.monotonic() >= self.deadline:
            self.stopped.set()
            raise TunnelFailure('relay_stopped')

    def __enter__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind(('127.0.0.1', self.port)); self.listener.listen(8)
            self.port = self.listener.getsockname()[1]; self.listener.settimeout(0.05)
            self.thread = threading.Thread(target=self.serve, daemon=True); self.thread.start()
            return self
        except BaseException:
            self.listener.close(); raise

    def __exit__(self, *_):
        self.stopped.set(); self.listener.close(); self.thread.join(timeout=1)
        for child in self.children: child.join(timeout=1)
        if any(child.is_alive() for child in self.children): raise TunnelFailure('relay_cleanup_timeout')

    def serve(self):
        try:
            attempts = 0
            while True:
                self.check()
                try: client, _ = self.listener.accept()
                except socket.timeout: continue
                if attempts >= self.limits.connections or not self.slots.acquire(blocking=False):
                    client.close(); continue
                attempts += 1
                child = threading.Thread(target=self.connection, args=(client,), daemon=True)
                try: child.start()
                except Exception:
                    self.slots.release(); client.close(); raise
                self.children.append(child)
        except Exception:
            self.stopped.set()

    def connection(self, client):
        count = 0
        def consume(size):
            nonlocal count
            count += size
            if count > self.limits.connection_bytes: raise TunnelFailure('relay_byte_limit')
        try:
            with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as remote:
                remote.settimeout(0.5); remote.connect(self.path)
                forward(client, remote, check=self.check, consume=consume, idle_seconds=self.limits.idle_seconds)
        except (TunnelFailure, OSError):
            pass
        finally:
            self.slots.release()
