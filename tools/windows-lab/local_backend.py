#!/usr/bin/env python3
"""Isolated actual Sikkerheit.Host for Windows labs; loopback portal and Fusion-only HTTPS."""
import argparse
import http.cookiejar
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def serve(root, database):
    if not re.fullmatch(r'sikkerheit_[a-z0-9_]*lab[a-z0-9_]*', database):
        raise ValueError('Dedicated lab database name required')
    environment = os.environ | {
        'ASPNETCORE_ENVIRONMENT': 'Development', 'Jobs__Enabled': 'false',
        'ConnectionStrings__Sikkerheit': f'Host=localhost;Port=55432;Database={database};Username=sikkerheit_app;Password=app-dev',
        'ConnectionStrings__SikkerheitOwner': f'Host=localhost;Port=55432;Database={database};Username=sikkerheit_owner;Password=owner-dev',
        'Hosting__PortalHosts__0': '127.0.0.1', 'Hosting__AgentHosts__0': '192.168.32.1',
        'Kestrel__Endpoints__Portal__Url': 'http://127.0.0.1:55444',
        'Kestrel__Endpoints__Agent__Url': 'https://192.168.32.1:55443',
        'Kestrel__Endpoints__Agent__Certificate__Path': str(root/'tls/server.pem'),
        'Kestrel__Endpoints__Agent__Certificate__KeyPath': str(root/'tls/server.key'),
        'Storage__LocalDirectory': str(root/'files'), 'SecurityLog__Directory': str(root/'security-log')}
    dotnet = Path.home()/'.dotnet/dotnet'
    with (root/'host.log').open('a') as log:
        process = subprocess.Popen([str(dotnet), str(REPO/'src/Sikkerheit.Host/bin/Debug/net10.0/Sikkerheit.Host.dll')],
                                   env=environment, cwd=REPO/'src/Sikkerheit.Host', stdout=log, stderr=subprocess.STDOUT)
        (root/'host.pid').write_text(str(process.pid))
        print(f'Isolated Host PID {process.pid}', flush=True)
        return process.wait()


def control(root, action, database):
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def request(path, body=None, headers=None):
        req = urllib.request.Request('http://127.0.0.1:55444'+path,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={'Content-Type': 'application/json', **(headers or {})})
        with opener.open(req, timeout=30) as response:
            raw = response.read()
            return json.loads(raw) if raw else None

    login = request('/auth/dev/login', {'entraUserId': '00000000-0000-4000-8000-000000000001',
                                      'displayName': 'Isolated lab admin', 'roles': ['Admin']})
    headers = {'X-CSRF-Token': login['csrfToken']}
    opener.addheaders = [('Cookie', '; '.join(c.name+'='+c.value for c in jar))]
    if action == 'enroll':
        if (root/'control.json').exists():
            raise ValueError('Existing lab ownership; use a new workspace')
        org = request('/api/v1/organizations', {'name': 'Native agent seven-day lab',
                                              'timezone': 'Europe/Oslo', 'reportLanguage': 'en'}, headers)
        prefix = f"/api/v1/organizations/{org['id']}"
        policy = request(prefix+'/policy-revisions')['items'][0]
        configuration = policy['configuration']
        configuration['agent'].update(scanIntervalHours=24, scanJitterMinutes=0, maxBufferDays=30)
        configuration['agent']['maxBatchAgeDays'] = 31
        request(prefix+'/policy-revisions', {'configuration': configuration}, headers | {'If-Match': f'"{policy["version"]}"'})
        key = request(prefix+'/enrollment-keys', {'label': 'Offline seven-day native lab'}, headers)
        (root/'enrollment.key').write_text(key['enrollmentKey'])
        os.chmod(root/'enrollment.key', 0o600)
        state = {'organizationId': org['id'], 'keyId': key['id'], 'database': database}
        (root/'control.json').write_text(json.dumps(state))
        print(json.dumps(state))
    else:
        state = json.loads((root/'control.json').read_text())
        prefix = f"/api/v1/organizations/{state['organizationId']}"
        if action == 'receipts':
            organization = str(__import__('uuid').UUID(state['organizationId']))
            sql = f"SELECT coalesce(json_agg(json_build_object('scanId',scan_id,'sequence',sequence,'payloadSha256',payload_hash,'receivedAt',received_at) ORDER BY sequence),'[]'::json) FROM scan_batch WHERE organization_id='{organization}'::uuid"
            output = subprocess.check_output(['docker', 'exec', 'sikkerheit-dev-pg', 'psql', '-U', 'postgres', '-d', state['database'], '-At', '-v', 'ON_ERROR_STOP=1', '-c', sql], text=True)
            receipts = json.loads(output)
            (root/'server-receipts.json').write_text(json.dumps(receipts, indent=2)+'\n')
            print(f'Exported {len(receipts)} owned lab receipts')
            return
        devices = request(prefix+'/devices')['items']
        if action == 'revoke':
            for device in devices:
                request(prefix+f"/devices/{device['id']}/revoke", {}, headers)
            request(prefix+f"/enrollment-keys/{state['keyId']}/revoke", {}, headers)
            print('Owned lab devices and key revoked')
        else:
            (root/'devices.json').write_text(json.dumps(devices, indent=2))
            print(json.dumps(devices, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['serve', 'enroll', 'devices', 'revoke', 'receipts'])
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--database', default='sikkerheit_native_lab')
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        raise ValueError('Prepare the protected TLS workspace first')
    raise SystemExit(serve(root, args.database) if args.action == 'serve' else control(root, args.action, args.database))
