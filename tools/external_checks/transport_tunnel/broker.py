"""Per-job immutable TCP destination exposed through one private Unix socket. No destination protocol."""
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import selectors
import socket
import stat
import threading
import time
import errno

from transport_tunnel.stream import TunnelFailure, forward

SPECIAL = tuple(ipaddress.ip_network(prefix) for prefix in (
    '192.0.0.0/24', '192.88.99.0/24', '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20'))


@dataclass(frozen=True)
class Endpoint:
    address: str
    port: int
    qualification_loopback: bool = False

    def __post_init__(self):
        try:
            address = ipaddress.ip_address(self.address)
            if str(address) != self.address or '%' in self.address or type(self.port) is not int \
                    or not 1 <= self.port <= 65535 or type(self.qualification_loopback) is not bool:
                raise ValueError()
            if self.qualification_loopback:
                if self.address not in ('127.0.0.1', '::1'): raise ValueError()
            elif not address.is_global or address.is_multicast or address.is_unspecified \
                    or address.is_loopback or address.is_reserved or getattr(address, 'ipv4_mapped', None) \
                    or address.version == 6 and address not in ipaddress.ip_network('2000::/3') \
                    or any(address.version == prefix.version and address in prefix for prefix in SPECIAL):
                raise ValueError()
        except (ValueError, TypeError):
            raise TunnelFailure('invalid_pinned_endpoint') from None


@dataclass(frozen=True)
class Limits:
    duration_seconds: float = 30
    connections: int = 32
    concurrent: int = 2
    connection_bytes: int = 1048576
    total_bytes: int = 8388608
    idle_seconds: float = 3

    def __post_init__(self):
        for value, maximum in ((self.connections, 256), (self.concurrent, 4),
                               (self.connection_bytes, 4194304), (self.total_bytes, 33554432)):
            if type(value) is not int or not 1 <= value <= maximum:
                raise TunnelFailure('invalid_tunnel_limits')
        for value, maximum in ((self.duration_seconds, 90), (self.idle_seconds, 5)):
            if type(value) not in (int, float) or not 0 < value <= maximum:
                raise TunnelFailure('invalid_tunnel_limits')


class Broker:
    def __init__(self, path, endpoint, *, limits, authorize, reserve_connection, container_socket=False, owner=None):
        if not isinstance(endpoint, Endpoint) or not isinstance(limits, Limits) \
                or not callable(authorize) or not callable(reserve_connection) or type(container_socket) is not bool:
            raise TunnelFailure('explicit_authority_required')
        self.path = Path(path).absolute()
        self.endpoint, self.limits = endpoint, limits
        self.authorize, self.reserve_connection = authorize, reserve_connection
        self.container_socket = container_socket
        self.owner = owner
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.deadline = time.monotonic() + limits.duration_seconds
        self.counts = {'attempts': 0, 'connected': 0, 'bytes': 0, 'active': 0, 'denied': 0, 'errors': 0}
        self.children = []
        self.listener = None
        self.identity = None
        self.thread = None

    def check(self):
        if self.stopped.is_set() or time.monotonic() >= self.deadline:
            self.stopped.set()
            raise TunnelFailure('tunnel_stopped')
        try:
            if self.authorize() is not True: raise TunnelFailure('authority_denied')
        except Exception:
            self.stopped.set()
            raise TunnelFailure('authority_denied') from None

    def snapshot(self):
        with self.lock: return dict(self.counts)

    def __enter__(self):
        info = self.path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise TunnelFailure('private_broker_directory_required')
        if self.path.exists() or self.path.is_symlink(): raise TunnelFailure('unowned_broker_path')
        self.check()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            if self.owner is None:
                self.listener.bind(str(self.path))
            else:
                self.owner.bind_broker(self.listener, self.path)
            info = self.path.lstat(); self.identity = (info.st_dev, info.st_ino)
            # The parent is owner-only; only the exact socket is mounted into an unprivileged container.
            self.path.chmod(0o666 if self.container_socket else 0o600)
            self.listener.listen(8); self.listener.settimeout(0.05)
            self.thread = threading.Thread(target=self.serve, daemon=True); self.thread.start()
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.stopped.set()
        if self.listener is not None: self.listener.close()
        if self.thread is not None: self.thread.join(timeout=1)
        for child in self.children: child.join(timeout=4)
        if any(child.is_alive() for child in self.children): raise TunnelFailure('broker_cleanup_timeout')
        if self.identity is not None:
            try: info = self.path.lstat()
            except FileNotFoundError: pass
            else:
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self.identity:
                    self.path.unlink()

    def serve(self):
        try:
            while True:
                self.check()
                try: client, _ = self.listener.accept()
                except socket.timeout: continue
                with self.lock:
                    allowed = self.counts['attempts'] < self.limits.connections and self.counts['active'] < self.limits.concurrent
                    if allowed:
                        self.counts['attempts'] += 1; self.counts['active'] += 1
                    else: self.counts['denied'] += 1
                if not allowed:
                    client.close(); continue
                # Total child objects/threads cannot exceed the bounded attempts count.
                thread = threading.Thread(target=self.connection, args=(client,), daemon=True)
                try: thread.start()
                except Exception:
                    client.close()
                    with self.lock: self.counts['active'] -= 1
                    raise
                self.children.append(thread)
        except Exception:
            self.stopped.set()

    def connect(self):
        self.check()
        address = ipaddress.ip_address(self.endpoint.address)
        remote = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
        remote.setblocking(False)
        try:
            code = remote.connect_ex((str(address), self.endpoint.port))
            if code not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK): raise OSError(code, 'connect_failed')
            until = min(self.deadline, time.monotonic() + 3)
            with selectors.DefaultSelector() as selector:
                selector.register(remote, selectors.EVENT_WRITE)
                while True:
                    self.check()
                    if time.monotonic() >= until: raise TunnelFailure('connect_timeout')
                    if selector.select(0.05): break
            if remote.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR): raise TunnelFailure('connect_failed')
            peer = remote.getpeername()
            if ipaddress.ip_address(peer[0]) != address or peer[1] != self.endpoint.port:
                raise TunnelFailure('connected_peer_mismatch')
            self.check()
            return remote
        except BaseException:
            remote.close(); raise

    def connection(self, client):
        connection_bytes = 0
        def consume(size):
            nonlocal connection_bytes
            self.check()
            with self.lock:
                if connection_bytes + size > self.limits.connection_bytes: raise TunnelFailure('connection_byte_limit')
                if self.counts['bytes'] + size > self.limits.total_bytes:
                    self.stopped.set(); raise TunnelFailure('job_byte_limit')
                connection_bytes += size; self.counts['bytes'] += size
        try:
            with client:
                self.check()
                if self.reserve_connection() is not True: raise TunnelFailure('connection_budget_denied')
                self.check()
                with self.connect() as remote:
                    with self.lock: self.counts['connected'] += 1
                    forward(client, remote, check=self.check, consume=consume, idle_seconds=self.limits.idle_seconds)
        except Exception:
            with self.lock: self.counts['errors'] += 1
        finally:
            with self.lock: self.counts['active'] -= 1
