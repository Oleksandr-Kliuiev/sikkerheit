"""Bounded full-duplex byte forwarding, including TCP/Unix half-close and cancellation."""
import errno
import selectors
import socket
import time


class TunnelFailure(Exception):
    pass


def forward(first, second, *, check, consume, idle_seconds=3, buffer_bytes=32768):
    sockets = (first, second)
    other = {first: second, second: first}
    pending = {first: bytearray(), second: bytearray()}
    readable = set(sockets)
    write_closed = set()
    last_effect = time.monotonic()
    for endpoint in sockets:
        endpoint.setblocking(False)
    with selectors.DefaultSelector() as selector:
        while True:
            check()
            if time.monotonic() - last_effect >= idle_seconds:
                raise TunnelFailure('idle_timeout')
            for endpoint in sockets:
                if other[endpoint] not in readable and not pending[endpoint] and endpoint not in write_closed:
                    try:
                        endpoint.shutdown(socket.SHUT_WR)
                    except OSError as error:
                        # A TLS peer may close/reset its TCP endpoint after the complete
                        # response and close_notify. There is no remaining write half then.
                        # Other socket errors must still fail the tunnel.
                        if error.errno not in (errno.ENOTCONN, errno.EPIPE): raise
                    write_closed.add(endpoint)
                flags = (selectors.EVENT_READ if endpoint in readable and len(pending[other[endpoint]]) < buffer_bytes else 0)
                if pending[endpoint]: flags |= selectors.EVENT_WRITE
                try:
                    selector.get_key(endpoint)
                except KeyError:
                    if flags: selector.register(endpoint, flags)
                else:
                    if flags: selector.modify(endpoint, flags)
                    else: selector.unregister(endpoint)
            if not selector.get_map():
                return
            for key, flags in selector.select(0.05):
                endpoint = key.fileobj
                if flags & selectors.EVENT_READ:
                    try:
                        data = endpoint.recv(min(8192, buffer_bytes - len(pending[other[endpoint]])))
                    except BlockingIOError:
                        continue
                    if data:
                        consume(len(data))
                        pending[other[endpoint]].extend(data)
                        last_effect = time.monotonic()
                    else:
                        readable.remove(endpoint)
                if flags & selectors.EVENT_WRITE and pending[endpoint]:
                    check()
                    try:
                        size = endpoint.send(pending[endpoint])
                    except BlockingIOError:
                        continue
                    if size <= 0: raise TunnelFailure('stream_closed')
                    del pending[endpoint][:size]
                    last_effect = time.monotonic()
