#!/usr/bin/env python3
"""Isolated Fusion NAT CONNECT proxy / TLS fixtures. No payload, header or key logging."""
import argparse
import gzip
import hashlib
import http.client
import http.server
import json
import select
import socket
import socketserver
import ssl
import threading
import sys
from datetime import datetime, timezone
from pathlib import Path

HOST = '192.168.32.1'
GUEST = '192.168.32.128'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    lock = threading.Lock()

    def record(kind, **values):
        with lock, (root / 'network-events.jsonl').open('a') as log:
            log.write(json.dumps({'utc': datetime.now(timezone.utc).isoformat(), 'kind': kind, **values}) + '\n')

    def context(name):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(root / 'tls' / (name + '.pem'), root / 'tls' / (name + '.key'))
        return ctx

    client_tls = ssl.create_default_context(cafile=str(root / 'tls/ca.pem'))

    class RestrictedServer(http.server.ThreadingHTTPServer):
        daemon_threads = True

        def verify_request(self, request, client_address):
            return client_address[0] == GUEST

        def handle_error(self, request, client_address):
            record('handler_error', port=self.server_address[1])

    class Fixture(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            if self.client_address[0] != GUEST:
                self.send_error(403)
                return
            self.rfile.read(min(int(self.headers.get('Content-Length', 0)), 4096))
            try:
                mode = json.loads((root / 'fixture-mode.json').read_text())['mode']
            except FileNotFoundError:
                mode = 'ok'
            mode = {55450: 'redirect', 55451: 'gzip', 55452: '502', 55453: '504', 55454: '429'}.get(self.server.server_port, mode)
            status = {'redirect': 307, '502': 502, '504': 504, '429': 429}.get(mode, 200)
            body = b'{"fixture":true}'
            if mode == 'gzip':
                body = gzip.compress(body)
            self.send_response(status)
            if mode == 'redirect':
                self.send_header('Location', 'https://192.168.32.1:55443/api/v1/agent/challenges')
            if mode == '429':
                self.send_header('Retry-After', '3')
            if mode == 'gzip':
                self.send_header('Content-Encoding', 'gzip')
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            record('fixture', mode=mode, status=status,
                   acceptEncoding=self.headers.get('Accept-Encoding'), port=self.server.server_port, tls=self.connection.version())

    class Inspection(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *_):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
            upstream = http.client.HTTPSConnection(HOST, 55443, context=client_tls, timeout=20)
            try:
                headers = {key: value for key, value in self.headers.items()
                           if key.lower() not in ('connection', 'transfer-encoding')}
                upstream.request('POST', self.path, body, headers)
                answer = upstream.getresponse()
                data = answer.read()
                if self.path == '/api/v1/agent/scans':
                    scan = json.loads(body)
                    receipt = json.loads(data)
                    mode = json.loads((root / 'proxy-mode.json').read_text()).get('mode')
                    lost = mode == 'lose_scan' and answer.status == 200 and not (root / 'lost-scan-response.json').exists()
                    evidence = dict(scanId=scan['scanId'], sequence=scan['sequence'], status=answer.status,
                                    payloadSha256=hashlib.sha256(body).hexdigest(), duplicate=receipt.get('duplicate'), lostResponse=lost)
                    record('scan_upstream', **evidence)
                    if lost:
                        (root / 'lost-scan-response.json').write_text(json.dumps(evidence))
                        self.close_connection = True
                        return
                self.send_response(answer.status)
                self.send_header('Content-Type', answer.getheader('Content-Type', 'application/json'))
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(data)
                self.close_connection = True
                record('inspection', path=self.path, status=answer.status, bytes=len(body))
            finally:
                upstream.close()

    inspection = context('inspection')

    class Proxy(socketserver.BaseRequestHandler):
        def handle(self):
            if self.client_address[0] != GUEST:
                return
            sock = self.request
            sock.settimeout(20)
            header = b''
            while b'\r\n\r\n' not in header and len(header) <= 16384:
                chunk = sock.recv(1)
                if not chunk:
                    return
                header += chunk
            first = header.split(b'\r\n', 1)[0].decode('ascii', 'strict').split()
            if len(first) != 3 or first[0] != 'CONNECT' or first[1] not in (HOST + ':55443', HOST + ':55446'):
                sock.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
                return
            try:
                mode = json.loads((root / 'proxy-mode.json').read_text())['mode']
            except FileNotFoundError:
                mode = 'tunnel'
            mode = {55455: 'inspection', 55456: '407', 55457: 'drop', 55458: '502', 55459: '504'}.get(self.server.server_address[1], mode)
            record('connect', mode=mode, target=first[1])
            if mode == 'drop':
                return
            if mode in ('502', '504', '407'):
                extra = b'Proxy-Authenticate: Basic realm="isolated-lab"\r\n' if mode == '407' else b''
                sock.sendall(b'HTTP/1.1 ' + mode.encode() + b' Lab failure\r\n' + extra + b'Content-Length: 0\r\n\r\n')
                return
            sock.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
            if mode in ('inspection', 'lose_scan'):
                try:
                    with inspection.wrap_socket(sock, server_side=True) as tls:
                        Inspection(tls, self.client_address, self.server)
                except (OSError, ssl.SSLError):
                    record('inspection_disconnected', error=str(sys.exception()), errorType=type(sys.exception()).__name__)
                return
            port = int(first[1].split(':')[1])
            with socket.create_connection((HOST, port), timeout=20) as upstream:
                for source in (sock, upstream):
                    source.settimeout(20)
                while True:
                    ready, _, _ = select.select([sock, upstream], [], [], 30)
                    if not ready:
                        return
                    for source in ready:
                        data = source.recv(65536)
                        if not data:
                            return
                        (upstream if source is sock else sock).sendall(data)

    class ProxyServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

        def handle_error(self, *_):
            record('proxy_disconnected', error=str(sys.exception()), errorType=type(sys.exception()).__name__)

    servers = []
    for port, certificate in [(55446, 'server'), (55447, 'wrong'), (55448, 'untrusted'), (55449, 'expired'), *[(port, 'server') for port in range(55450, 55455)]]:
        server = RestrictedServer((HOST, port), Fixture)
        server.socket = context(certificate).wrap_socket(server.socket, server_side=True)
        servers.append(server)
    for port in (55445, *range(55455, 55460)):
        servers.append(ProxyServer((HOST, port), Proxy))
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    record('started', ports=[server.server_address[1] for server in servers])
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    main()
