"""Private fault bridge for one owned Windows lab; production listener accepts only the Caddy peer."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import threading

DOMAIN = 'sikkerheit-vps-win-lab-20261024.tail12766b.ts.net'
MODES = {'pass', 'block_scans', 'drop_once'}
HOP = {'connection', 'transfer-encoding', 'content-length', 'host', 'accept-encoding'}


class Bridge:
    def __init__(self, root, identifier, upstream=('127.0.0.1', 18080)):
        self.root, self.identifier, self.upstream = Path(root), identifier, upstream
        self.lock = threading.Lock()
        self.dropped = False

    def mode(self):
        value = json.loads((self.root / 'fault-control.json').read_text())
        if value['identifier'] != self.identifier or value['mode'] not in MODES:
            raise ValueError('Fault control ownership/mode mismatch')
        return value['mode']

    def record(self, value):
        value['at'] = datetime.now(timezone.utc).isoformat()
        with self.lock, (self.root / 'fault-events.jsonl').open('a') as stream:
            stream.write(json.dumps(value) + '\n')
            stream.flush()
            os.fsync(stream.fileno())


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def reply(self, status, body=b'', headers=None):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_POST(self):
        bridge = self.server.bridge
        if self.headers.get('Host') != DOMAIN or not self.path.startswith('/api/v1/agent/') or '?' in self.path:
            return self.reply(404)
        try:
            size = int(self.headers.get('Content-Length', '-1'))
            if not 0 <= size <= 8 * 1024**2:
                return self.reply(413)
            body = self.rfile.read(size)
            scan = self.path.endswith('/scans')
            event = {'kind': 'scan' if scan else 'request', 'path': self.path}
            if scan:
                value = json.loads(body)
                event.update(scanId=value['scanId'], sequence=value['sequence'],
                             sha256=hashlib.sha256(body).hexdigest(), bytes=len(body))
            mode = bridge.mode()
            if scan and mode == 'block_scans':
                bridge.record({**event, 'forwarded': False, 'status': 503})
                return self.reply(503, b'', {'Retry-After': '120'})
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            headers.update(Host=DOMAIN, **{'Content-Length': str(size), 'X-Forwarded-Proto': 'https'})
            connection = http.client.HTTPConnection(*bridge.upstream, timeout=35)
            try:
                connection.request('POST', self.path, body=body, headers=headers)
                response = connection.getresponse()
                data = response.read()
                status = response.status
                out = {k: v for k, v in response.getheaders() if k.lower() not in HOP}
            finally:
                connection.close()
            drop = False
            if scan and 200 <= status < 300:
                event['duplicate'] = json.loads(data)['duplicate']
                with bridge.lock:
                    if mode == 'drop_once' and not bridge.dropped:
                        bridge.dropped = drop = True
            bridge.record({**event, 'forwarded': True, 'status': status, 'receiptDropped': drop})
            if drop:
                # The upstream success is fully received and durably recorded before withholding it.
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                self.connection.close()
                return
            self.reply(status, data, out)
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            self.close_connection = True
            try:
                self.reply(502)
            except OSError:
                pass

    def do_GET(self):
        self.reply(404)


def server(root, identifier, port=18082, upstream=('127.0.0.1', 18080), bind='127.0.0.1', peer=None):
    value = ThreadingHTTPServer((bind, port), Handler)
    if peer:
        value.verify_request = lambda _request, address: address[0] == peer
    value.daemon_threads = True
    value.bridge = Bridge(root, identifier, upstream)
    return value


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--identifier', required=True)
    args = parser.parse_args()
    root = args.work.resolve(strict=True)
    if root != Path('/srv/sikkerheit-test-artifacts/windows-agent-vps-v2-20261024-resilience'):
        raise ValueError('Owned VPS artifact directory required')
    if (root / 'owner.txt').read_text().strip() != args.identifier:
        raise ValueError('Owner mismatch')
    server(root, args.identifier, bind='172.30.42.1', peer='172.30.42.2').serve_forever()
