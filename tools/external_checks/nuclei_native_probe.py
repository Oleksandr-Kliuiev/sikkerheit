"""Synthetic HTTP corpus inside a Linux network-none container. No external target accepted."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
import tempfile

sys.path.insert(0, '/opt/sikkerheit')
from containers import bounded, ExecutionFailure
from nuclei_adapter.arguments import argv, environment
from nuclei_adapter.output import normalize
from nuclei_adapter.registry import load, InvalidNucleiInput
from nuclei_adapter.runner import run
from nuclei_adapter.managed_worker import request as managed_request, execute as managed_execute
from transport_tunnel.broker import Broker, Endpoint, Limits
import transport_tunnel.broker as broker_module

CANARY = 'SYNTHETIC_SECRET_MUST_NEVER_LEAVE_NUCLEI_4cae86'


def main():
    registry = load()
    assert hashlib.sha256(Path('/opt/nuclei').read_bytes()).hexdigest() == registry['engine']['sha256']
    https = sys.argv[1:] == ['--https']
    assert not sys.argv[1:] or https
    target = {'host': 'service.example.invalid', 'service': 'https' if https else 'http',
              'port': 8443 if https else 8080}
    expected_host = 'service.example.invalid:' + str(target['port'])
    requests, canary_requests = [], []
    sni_names = []
    stream_errors = []
    original_forward = broker_module.forward
    def measured_forward(*args, **kwargs):
        try: return original_forward(*args, **kwargs)
        except Exception as error:
            stream_errors.append({'type': type(error).__name__, 'errno': getattr(error, 'errno', None)})
            raise
    broker_module.forward = measured_forward
    mode = 'positive'

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append({'path': self.path, 'host': self.headers.get('Host'), 'method': 'GET'})
            if mode == 'timeout': time.sleep(5)
            if mode == 'redirect':
                self.send_response(302); self.send_header('Location', f'http://127.0.0.1:{canary.server_port}/escape')
                self.end_headers(); return
            positive = mode == 'positive' and self.headers.get('Host') == expected_host
            content_type = 'text/html'
            if positive and self.path == '/':
                body = '<title>Index of /</title><a href="http://127.0.0.1:1/never">' + CANARY + '</a>'
            elif positive and self.path == '/.git/HEAD':
                content_type = 'text/plain'; body = 'ref: refs/heads/main\n'
            elif positive and self.path == '/v2/_catalog':
                content_type = 'application/json'; body = json.dumps({'repositories': [CANARY]})
            else: body = '<title>Normal application</title>'
            self.send_response(200 if positive else 404)
            self.send_header('Content-Type', content_type); self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            try: self.wfile.write(body.encode())
            except (BrokenPipeError, ConnectionResetError): pass

        def log_message(self, *_): pass

    class CanaryHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            canary_requests.append(self.path); self.send_response(200); self.end_headers()

        def log_message(self, *_): pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    if https:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain('/fixtures/cert.pem', '/fixtures/key.pem')
        tls.sni_callback = lambda _sock, name, _context: sni_names.append(name)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    canary = ThreadingHTTPServer(('127.0.0.1', 0), CanaryHandler)
    for fixture in (server, canary):
        threading.Thread(target=fixture.serve_forever, daemon=True).start()
    results = []
    try:
        for mode in ('positive', 'fixed', 'redirect', 'timeout'):
            for entry in registry['templates']:
                before = len(requests)
                args = ['env', '-i', *[key + '=' + value for key, value in environment().items()],
                        *argv(registry, entry['id'], target, server.server_port)]
                measured = bounded(args, timeout=8, maximum=262144)
                try:
                    minimized = normalize(measured['stdout'], measured['code'], registry,
                                          entry['id'], target, server.server_port)
                except InvalidNucleiInput:
                    # A schema-only debug receipt, never response data or source text.
                    values = [json.loads(line) for line in measured['stdout'].splitlines()]
                    return print(json.dumps({'passed': False, 'case': mode, 'checkId': entry['id'],
                                             'exitCode': measured['code'],
                                             'fields': [sorted(value) for value in values],
                                             'endpointFields': [{key: value.get(key) for key in
                                                                 ('host', 'port', 'scheme', 'matched-at', 'matcher-status')}
                                                                for value in values],
                                             'stderrSha256': hashlib.sha256(measured['stderr']).hexdigest(),
                                             'stderrBytes': len(measured['stderr'])}))
                emitted = json.dumps(minimized)
                assert CANARY not in emitted
                observed = requests[before:]
                assert len(observed) == 1, (mode, entry['id'], len(observed))
                assert observed[0] == {'path': entry['path'], 'host': expected_host, 'method': 'GET'}
                assert not canary_requests
                if mode == 'positive': assert minimized['facts']['matched'] is True
                elif mode in ('fixed', 'redirect'):
                    # The service answered (404 or an unfollowed 302): a negative measurement.
                    assert minimized['facts'] == {'matched': False, 'evidenceKind': 'response'}, minimized
                else: assert minimized['facts'] is None and minimized['status'] == 'unsupported'
                results.append({'case': mode, 'checkId': entry['id'], 'exitCode': measured['code'],
                                'requests': len(observed), 'noSecretInMinimized': True, 'result': minimized,
                                'stdoutSha256': hashlib.sha256(measured['stdout']).hexdigest(),
                                'stderrSha256': hashlib.sha256(measured['stderr']).hexdigest(),
                                'stderrBytes': len(measured['stderr'])})
        # A stopped HTTP listener and tool failure cannot become a negative or clean result.
        closed_socket = socket.socket(); closed_socket.bind(('127.0.0.1', 0))
        closed_port = closed_socket.getsockname()[1]; closed_socket.close()
        args = ['env', '-i', *[key + '=' + value for key, value in environment().items()],
                *argv(registry, registry['templates'][0]['id'], target, closed_port)]
        measured = bounded(args, timeout=8, maximum=262144)
        minimized = normalize(measured['stdout'], measured['code'], registry,
                              registry['templates'][0]['id'], target, closed_port)
        assert minimized['facts'] is None
        results.append({'case': 'refused', 'result': minimized, 'exitCode': measured['code']})
        mode = 'positive'
        with tempfile.TemporaryDirectory(prefix='nuclei-broker-') as temporary:
            socket_path = str(Path(temporary) / 'broker.sock')
            limits = Limits(duration_seconds=20, connections=3, concurrent=1, connection_bytes=131072,
                            total_bytes=393216, idle_seconds=4)
            reserved = []
            def reserve(): reserved.append(True); return True
            before = len(requests)
            with Broker(socket_path, Endpoint('127.0.0.1', server.server_port, qualification_loopback=True),
                        limits=limits, authorize=lambda: True, reserve_connection=reserve) as broker:
                # Only the local fixture substitutes its temporary socket path. The installed
                # entrypoint uses the fixed mounted /broker.sock; native managed proof is separate.
                validated = managed_request(json.dumps({'schemaVersion': 'sikkerheit-transport-worker-v1',
                    'adapter': 'nuclei', **target, 'checks': [entry['id'] for entry in registry['templates']]}).encode())
                receipt = managed_execute(validated, executor=lambda value: run(value, socket_path))
                assert receipt['unsupportedCapabilities'] == []
                until = time.monotonic() + 1
                while broker.snapshot()['active'] and time.monotonic() < until: time.sleep(.02)
                stats = broker.snapshot()
            assert not Path(socket_path).exists()
            assert len(reserved) == 3 and len(requests) - before == 3
            assert all(result['facts'] and result['facts']['matched'] is True for result in receipt['checks'])
            assert stats['attempts'] == stats['connected'] == 3 and stats['active'] == 0, stats
            assert stats['errors'] == 0, {'broker': stats, 'streamErrors': stream_errors}
            assert CANARY not in json.dumps(receipt)
            results.append({'case': 'runtime-relay', 'result': receipt, 'broker': stats, 'managedWrapper': True,
                            'reservations': len(reserved), 'socketRemoved': True})
        print(json.dumps({'passed': True, 'qualificationOnly': True, 'cases': results,
                          'canaryRequests': len(canary_requests), 'rulesRevision': registry['rulesRevision'],
                          'network': 'none', 'coverage': 'answered_negative', 'service': target['service'],
                          'sniPreserved': (bool(sni_names) and all(name == target['host'] for name in sni_names))
                                          if https else None}))
    finally:
        for fixture in (server, canary): fixture.shutdown(); fixture.server_close()


if __name__ == '__main__': main()
