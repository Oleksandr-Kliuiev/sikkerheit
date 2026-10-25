"""Loopback-only visual harness. Synthetic lab cookies stay server-side; live auth and app code are unchanged."""
import hashlib
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
import secrets
from urllib.parse import parse_qs, urlsplit

from portal_acceptance_lab import WORK, LAB

sessions = json.loads((LAB / 'lab-sessions.json').read_text())
backend_port = json.loads((LAB / 'lab-identity.json').read_text())['port']
tickets = {secrets.token_urlsafe(32): role for role in ['Admin','Technician','Reader']}
TARGET = '/organizations/01a16311-1796-750c-907d-f878392c5bb2'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def reply(self, status, body=b'', content_type='text/html; charset=utf-8', headers=None):
        self.send_response(status)
        self.send_header('Content-Type',content_type)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        for k,v in (headers or {}).items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        if self.headers.get('Host') not in ['127.0.0.1:'+str(self.server.server_port),'localhost:'+str(self.server.server_port)]:
            self.reply(403); return
        url = urlsplit(self.path)
        if url.scheme or url.netloc: self.reply(400); return
        if url.path == '/acceptance':
            body = '<!doctype html><html lang="en"><meta charset="utf-8"><title>Local Sikkerheit acceptance</title><h1>LOCAL ACCEPTANCE ONLY</h1><p>Copied data, synthetic roles. No Entra role assignments or live changes.</p>'
            for role in ['Admin','Technician','Reader']:
                body += '<p><a href="/acceptance/login?role='+role+'">Open as '+role+'</a></p>'
            body += '<p><a href="/acceptance/preview">Simulated report with current data</a></p><p><a href="/acceptance/completed">Completed week 42 test export</a></p></html>'
            self.reply(200,body.encode()); return
        if url.path == '/acceptance/login':
            role = parse_qs(url.query).get('role',[''])[0]
            ticket = next((k for k,v in tickets.items() if v==role),None)
            if not ticket: self.reply(400); return
            self.reply(303,headers={'Location':TARGET+'/assessments','Set-Cookie':
                'SikkerheitAcceptance='+ticket+'; Path=/; HttpOnly; SameSite=Strict'})
            return
        if url.path == '/acceptance/close':
            self.reply(200,b'Local acceptance session cleared.',headers={
                'Set-Cookie':'SikkerheitAcceptance=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict'})
            return
        if url.path in ['/acceptance/preview','/acceptance/completed']:
            preview = url.path.endswith('preview')
            path = WORK / ('preview-nb.private.html' if preview else 'completed-week42.private.html')
            if not path.exists(): self.reply(404); return
            body = path.read_text()
            warning = ('LOCAL SIMULATION — week 43 is NOT complete on 22 October. Generation is simulated on 26 October using a copied snapshot. NOT A PRODUCTION REPORT.'
                if preview else 'LOCAL ACCEPTANCE EXPORT — completed week 42 predates the first collection. It cannot describe the 22 October results.')
            body = body.replace('<body>','<body><aside style="background:#fff1c4;color:#332000;padding:20px;border:3px solid #be8d00;font-weight:bold">'+warning+'</aside>',1)
            self.reply(200,body.encode(),headers={'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; img-src data:",'X-Content-Type-Options':'nosniff'})
            return
        cookie = SimpleCookie(); cookie.load(self.headers.get('Cookie',''))
        item = cookie.get('SikkerheitAcceptance'); role = tickets.get(item.value) if item else None
        if not role:
            if url.path.startswith('/api/'): self.reply(401,b'{"code":"session_required"}','application/json')
            else: self.reply(303,headers={'Location':'/acceptance'})
            return
        if url.path.startswith('/auth/'): self.reply(403); return
        connection = http.client.HTTPConnection('127.0.0.1',backend_port,timeout=60)
        try:
            headers={'Host':'sikkerheit.vardahei.tech','Cookie':'__Host-sikkerheit-session='+sessions[role]['session'],
                     'Accept-Language':self.headers.get('Accept-Language','nb')}
            connection.request('GET',self.path,headers=headers)
            response=connection.getresponse();body=response.read()
            copied={k:v for k,v in response.getheaders() if k.lower() in ['content-disposition','content-security-policy','x-content-type-options','content-language']}
            self.reply(response.status,body,response.getheader('Content-Type','application/octet-stream'),copied)
        except OSError: self.reply(502)
        finally: connection.close()

    def do_POST(self):
        # Visual tests cannot mutate even the local copy; deliberate API write checks run in the separate driver.
        self.reply(403,b'{"code":"visual_harness_read_only"}','application/json')


if __name__ == '__main__':
    os.umask(0o077)
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    with (WORK/'gateway.json').open('x') as out:
        json.dump({'port':server.server_port,'pid':os.getpid(),'loopbackOnly':True,'syntheticRolesOnly':True},out)
    print('Local visual acceptance gateway ready on port '+str(server.server_port),flush=True)
    server.serve_forever()
