"""Local HTTPS/SigV4 simulator only. It is NOT a production WORM store or proof of physical immutability."""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import ssl
from urllib.parse import parse_qsl, quote, unquote, urlsplit
from xml.etree.ElementTree import Element, SubElement, tostring

WRITER = ('sikkerheit-local-test', 'sikkerheit-local-test-secret')
READER = ('sikkerheit-local-restore', 'sikkerheit-local-restore-secret')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args): pass

    def reply(self, status, data=b'', headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items(): self.send_header(key, value)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(data)

    def authenticate(self, body):
        header = self.headers.get('Authorization', '')
        match = re.fullmatch(r'AWS4-HMAC-SHA256 Credential=([^/]+)/([^,]+),\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]+)', header)
        if not match: return False
        access, scope, signed, signature = match.groups()
        credentials = dict([WRITER, READER])
        if access not in credentials or (access == READER[0] and self.command == 'PUT'): return False
        parts = scope.split('/')
        if len(parts) != 4 or parts[2:] != ['s3', 'aws4_request']: return False
        timestamp = self.headers.get('x-amz-date', '')
        try:
            if abs((datetime.now(timezone.utc) - datetime.strptime(timestamp, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)).total_seconds()) > 300:
                return False
        except ValueError: return False
        uri = urlsplit(self.path)
        query = '&'.join(quote(k, safe='-_.~') + '=' + quote(v, safe='-_.~')
                         for k, v in sorted(parse_qsl(uri.query, keep_blank_values=True)))
        headers = ''.join(key + ':' + ','.join(self.headers.get_all(key, [])).strip() + '\n' for key in signed.split(';'))
        digest = hashlib.sha256(body).hexdigest()
        if self.headers.get('x-amz-content-sha256') != digest: return False
        canonical = self.command + '\n' + uri.path + '\n' + query + '\n' + headers + '\n' + signed + '\n' + digest
        text = 'AWS4-HMAC-SHA256\n' + timestamp + '\n' + scope + '\n' + hashlib.sha256(canonical.encode()).hexdigest()
        key = ('AWS4' + credentials[access]).encode()
        for item in parts: key = hmac.new(key, item.encode(), hashlib.sha256).digest()
        return hmac.compare_digest(hmac.new(key, text.encode(), hashlib.sha256).hexdigest(), signature)

    def handle_request(self):
        length = int(self.headers.get('Content-Length', '0'))
        if length > 65536: return self.reply(413)
        body = self.rfile.read(length)
        if not self.authenticate(body): return self.reply(403)
        query = dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True))
        if 'object-lock' in query:
            return self.reply(200, b'<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>')
        if 'versioning' in query:
            return self.reply(200, b'<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>')
        if 'lifecycle' in query:
            return self.reply(200, b'<LifecycleConfiguration><Rule><ID>sikkerheit-journal-expiry</ID><Status>Enabled</Status><Filter><Prefix></Prefix></Filter><Expiration><Days>45</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>')
        if 'acl' in query:
            return self.reply(200, b'<AccessControlPolicy><AccessControlList /></AccessControlPolicy>')
        if 'versions' in query:
            result = Element('ListVersionsResult')
            SubElement(result, 'IsTruncated').text = 'false'
            for path in sorted(self.server.state.glob('*.metadata')):
                data = json.loads(path.read_text())
                version = SubElement(result, 'Version')
                SubElement(version, 'Key').text = data['key']
                SubElement(version, 'VersionId').text = 'v1'
            return self.reply(200, tostring(result))
        key = unquote(urlsplit(self.path).path.split('/')[-1])
        if not re.fullmatch(r'\d{8}T\d{13}Z-[0-9a-f]{32}\.json', key): return self.reply(400)
        content = self.server.state / key
        metadata = self.server.state / (key + '.metadata')
        if self.command == 'PUT':
            if content.exists() or self.headers.get('If-None-Match') != '*': return self.reply(412)
            if self.headers.get('x-amz-object-lock-mode') != 'COMPLIANCE': return self.reply(400)
            content.write_bytes(body)
            metadata.write_text(json.dumps({'key': key, 'headers': {k.lower(): v for k, v in self.headers.items() if k.lower().startswith('x-amz-')}}))
        if not content.exists(): return self.reply(404)
        headers = json.loads(metadata.read_text())['headers']
        headers['x-amz-version-id'] = 'v1'
        self.reply(200, content.read_bytes(), headers)

    do_GET = handle_request
    do_HEAD = handle_request
    do_PUT = handle_request


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--certificate', type=Path, required=True)
    parser.add_argument('--private-key', type=Path, required=True)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--port', type=int, default=18443)
    args = parser.parse_args()
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    server = ThreadingHTTPServer(('0.0.0.0', args.port), Handler)
    server.state = args.state
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.certificate, args.private_key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
