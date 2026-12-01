import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import unittest

spec = importlib.util.spec_from_file_location('windows_fault', Path(__file__).resolve().parents[1] / 'windows_vps_fault_proxy.py')
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


class FaultProxyTests(unittest.TestCase):
    def test_block_never_forwards_and_lost_success_retries_exact_bytes(self):
        received = []

        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, *_): pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                duplicate = body in received
                received.append(body)
                value = json.dumps({'duplicate': duplicate}).encode()
                self.send_response(200); self.send_header('Content-Length', str(len(value))); self.end_headers(); self.wfile.write(value)

        upstream = ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bridge = module.server(root, 'owned', 0, upstream.server_address)
            threading.Thread(target=bridge.serve_forever, daemon=True).start()

            def mode(value):
                (root / 'fault-control.json').write_text(json.dumps({'identifier': 'owned', 'mode': value}))

            def request():
                c = http.client.HTTPConnection(*bridge.server_address, timeout=3)
                try:
                    c.request('POST', '/api/v1/agent/scans', body=b'{"scanId":"s","sequence":2}', headers={'Host': module.DOMAIN, 'Authorization': 'Bearer DO_NOT_LOG'})
                    response = c.getresponse(); return response.status, response.read()
                finally: c.close()

            try:
                mode('block_scans'); self.assertEqual(503, request()[0]); self.assertEqual([], received)
                mode('drop_once')
                with self.assertRaises(http.client.RemoteDisconnected): request()
                self.assertEqual(1, len(received))
                status, body = request(); self.assertEqual(200, status); self.assertTrue(json.loads(body)['duplicate'])
                self.assertEqual(received[0], received[1])
                log = (root / 'fault-events.jsonl').read_text()
                self.assertNotIn('DO_NOT_LOG', log)
                events = [json.loads(line) for line in log.splitlines()]
                self.assertEqual([False, True, True], [e['forwarded'] for e in events])
                self.assertEqual([True, False], [e['receiptDropped'] for e in events[1:]])
                bridge.verify_request = lambda _request, _address: False
                with self.assertRaises(http.client.RemoteDisconnected): request()
                self.assertEqual(2, len(received), 'A rejected peer must not reach the upstream')
            finally:
                bridge.shutdown(); bridge.server_close()
        upstream.shutdown(); upstream.server_close()


if __name__ == '__main__':
    unittest.main()
