"""HTTP acceptance of the isolated restored app, using a disposable local technical session."""
from collections import Counter
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from full_restore_material import WORK, save
from full_restore_runtime import compose


def verify(label=''):
    port = json.loads((WORK / 'lab-identity.json').read_text())['port']
    origin = 'http://127.0.0.1:' + str(port)
    host = 'sikkerheit.vardahei.tech'
    checks = []

    def get(path, expected=200, session=None, name=None, target_host=host):
        headers = {'Host': target_host, 'Accept-Language': 'nb'}
        if session: headers['Cookie'] = '__Host-sikkerheit-session=' + session
        request = urllib.request.Request(origin + path, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=90) as answer:
                status, body = answer.status, answer.read()
        except urllib.error.HTTPError as answer:
            status, body = answer.code, answer.read()
        key = (name or re.sub('[^a-z0-9]+', '-', path.lower()).strip('-')) + label
        evidence = WORK / ('http-' + key + '.private')
        with evidence.open('xb') as stream: stream.write(body)
        evidence.chmod(0o600)
        checks.append({'name': key, 'status': status, 'expected': expected, 'bytes': len(body),
                       'sha256': hashlib.sha256(body).hexdigest()})
        if status != expected: raise ValueError('http_status_' + key + '_' + str(status))
        return body

    ready = False
    for attempt in range(45):
        try:
            request = urllib.request.Request(origin + '/health', headers={'Host': host})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5) as answer:
                ready = answer.status == 200
            if ready: break
        except (OSError, urllib.error.URLError): pass
        time.sleep(1)
    if not ready: raise ValueError('restored_app_not_ready')
    get('/health', name='health')
    if json.loads(get('/ready', name='readiness')) != {'status': 'ready'}: raise ValueError('readiness')
    page = get('/', name='portal-shell').decode()
    assets = re.findall(r'(?:src|href)="(/assets/[^"?]+)"', page)
    if not assets: raise ValueError('portal_assets_missing')
    for index, asset in enumerate(assets): get(asset, name='portal-asset-' + str(index))
    get('/api/v1/me', 401, name='unauthenticated-me')
    get('/api/v1/organizations', 401, name='unauthenticated-organizations')
    get('/api/v1/agent/config', 404, name='agent-host-disabled', target_host='disabled.invalid')
    result = compose('run', '--rm', '--no-deps', 'probe', 'session', phase='probe-local-session' + label, timeout=150)
    session = json.loads(result.stdout)['localLabSession']
    me = json.loads(get('/api/v1/me', session=session, name='authenticated-me'))
    if me['roles'] != ['Admin']: raise ValueError('staff_roles')
    org = '/api/v1/organizations/01a16311-1796-750c-907d-f878392c5bb2'
    orgs = json.loads(get('/api/v1/organizations', session=session, name='organizations'))
    if len(orgs['items']) != 1: raise ValueError('organization_count')
    get(org, session=session, name='organization')
    policies = json.loads(get(org + '/policy-revisions', session=session, name='policies'))
    if max(x['version'] for x in policies['items']) != 2: raise ValueError('policy_version')
    connection = json.loads(get(org + '/m365-connection', session=session, name='m365-connection'))
    if connection['status'] != 'active': raise ValueError('connection_status')
    runs = json.loads(get(org + '/collection-runs', session=session, name='runs'))
    if len(runs['items']) != 1 or runs['items'][0]['state'] != 'completed': raise ValueError('collection_run')
    assessments = json.loads(get(org + '/assessments?limit=100', session=session, name='assessments'))['items']
    graph = [x for x in assessments if x['checkId'].startswith('M365-')]
    ids = sorted(set(x['checkId'] for x in graph))
    if (len(graph) != 63 or ids != ['M365-00' + str(n) for n in range(1, 7)]
        or any(x['assessmentMode'] != 'informational' for x in graph)):
        raise ValueError('six_informational_checks')
    get(org + '/findings', session=session, name='findings')
    get(org + '/reports', session=session, name='reports')
    get(org + '/audit-events?limit=100', session=session, name='audit')
    get('/api/v1/staff', session=session, name='staff')
    get('/api/v1/organizations/ffffffff-ffff-4fff-bfff-ffffffffffff', 404, session=session, name='missing-organization')
    save('verification-http' + label, {'checks': checks, 'graphAssessmentCount': len(graph), 'm365Checks': ids,
         'informationalOnly': True, 'results': dict(Counter(x['result'] or 'null' for x in graph)),
         'technicalLocalSession': True, 'realSsoMfaTested': False, 'm365RequestsMade': False,
         'jobsEnabled': False, 'schedulerEnabled': False})
    print(json.dumps({'httpChecksPassed': len(checks), 'm365Assessments': len(graph), 'checks': ids,
                      'informationalOnly': True, 'realSsoMfaTested': False}))


if __name__ == '__main__':
    import sys
    os.umask(0o077)
    verify(sys.argv[1] if len(sys.argv) > 1 else '')
