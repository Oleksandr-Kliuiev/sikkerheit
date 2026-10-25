"""HTTP checks of all restored slices; only a loopback lab session and saved report files."""
from collections import Counter
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from full_restore_material import WORK, save
from full_restore_runtime import compose


def verify():
    profile = json.loads((WORK / 'profile.json').read_text())
    history = json.loads((WORK / 'probe-history-after.stdout.private').read_text())
    port = json.loads((WORK / 'lab-identity.json').read_text())['port']
    origin = 'http://127.0.0.1:' + str(port)
    checks = []
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def get(path, name, expected=200, session=None, host='sikkerheit.vardahei.tech'):
        headers = {'Host': host, 'Accept-Language': 'nb'}
        if session:
            headers['Cookie'] = '__Host-sikkerheit-session=' + session
        request = urllib.request.Request(origin + path, headers=headers)
        try:
            with opener.open(request, timeout=90) as response:
                status, body = response.status, response.read(8 * 1024 * 1024)
        except urllib.error.HTTPError as response:
            status, body = response.code, response.read(8 * 1024 * 1024)
        file = WORK / ('http-' + name + '.private')
        with file.open('xb') as output: output.write(body)
        file.chmod(0o600)
        checks.append({'name': name, 'status': status, 'expected': expected,
                       'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()})
        if status != expected:
            raise ValueError('restored_http_status_' + name + '_' + str(status))
        return body

    for attempt in range(45):
        try:
            with opener.open(urllib.request.Request(origin + '/health', headers={'Host': 'sikkerheit.vardahei.tech'}), timeout=3) as response:
                if response.status == 200: break
        except (OSError, urllib.error.URLError): pass
        time.sleep(1)
    get('/health', 'health')
    assert json.loads(get('/ready', 'readiness')) == {'status': 'ready'}
    page = get('/', 'portal-shell').decode()
    assets = re.findall(r'(?:src|href)="(/assets/[^"?]+)"', page)
    assert assets
    for index, asset in enumerate(assets): get(asset, 'asset-' + str(index))
    get('/api/v1/me', 'anonymous-me', expected=401)
    get('/api/v1/organizations', 'anonymous-orgs', expected=401)
    get('/api/v1/agent/config', 'disabled-agent-host', expected=404, host='disabled.invalid')
    result = compose('run', '--rm', '--no-deps', 'probe', 'session', phase='probe-local-session', timeout=150)
    session = json.loads(result.stdout)['localLabSession']
    me = json.loads(get('/api/v1/me', 'authenticated-me', session=session))
    assert me['roles'] == ['Admin']
    assert me['reportAutomation']['processingEnabled'] is False
    assert me['reportAutomation']['scheduledReportsEnabled'] is False
    org = '/api/v1/organizations/01a16311-1796-750c-907d-f878392c5bb2'
    orgs = json.loads(get('/api/v1/organizations', 'organizations', session=session))
    assert len(orgs['items']) == 1
    get(org, 'organization', session=session)
    policies = json.loads(get(org + '/policy-revisions', 'policies', session=session))
    assert max(row['version'] for row in policies['items']) == 2
    connection = json.loads(get(org + '/m365-connection', 'connection', session=session))
    assert connection['status'] == 'active'

    def pages(path, name):
        rows, cursor, seen = [], None, set()
        for index in range(30):
            query = path + ('&' if '?' in path else '?') + 'limit=100'
            if cursor: query += '&cursor=' + urllib.parse.quote(cursor, safe='')
            page = json.loads(get(query, name + '-' + str(index), session=session))
            rows.extend(page['items'])
            cursor = page.get('nextCursor')
            if not cursor: return rows
            assert cursor not in seen
            seen.add(cursor)
        raise ValueError('pagination_not_terminated')

    runs = pages(org + '/collection-runs', 'runs')
    assert {r['id'] for r in runs} == {r['id'] for r in history['runs']}
    assert len(runs) == profile['expectedRuns'] and all(r['state'] == 'completed' for r in runs)
    current = pages(org + '/assessments?scope=current', 'current')
    all_rows = pages(org + '/assessments?scope=all', 'history')
    assert len(all_rows) == len(history['assessments'])
    assert {r['id'] for r in all_rows} == {r['id'] for r in history['assessments']}
    assert len({r['id'] for r in all_rows}) == len(all_rows)
    expected_current = {}
    for row in sorted(history['assessments'], key=lambda r: (r['evaluated_at'], r['id'])):
        if row['assessment_scope'] == 'current': expected_current[row['subject_id'], row['check_id']] = row
    assert {r['id'] for r in current} == {r['id'] for r in expected_current.values()}
    graph = [r for r in all_rows if r['checkId'].startswith('M365-')]
    ids = sorted({r['checkId'] for r in graph})
    assert ids == ['M365-00' + str(n) for n in range(1, 7)]
    assert len(graph) == profile['expectedRuns'] * 63
    assert all(r['assessmentMode'] == 'informational' and r['result'] is None and r['severity'] is None for r in graph)
    get(org + '/findings', 'findings', session=session)
    reports = pages(org + '/reports', 'reports')
    downloads = 0
    for row in reports:
        if row['state'] == 'ready':
            body = get(org + '/reports/' + row['id'] + '/download', 'report-file-' + str(downloads), session=session)
            assert b'<html' in body.lower()
            downloads += 1
    get(org + '/audit-events?limit=100', 'audit', session=session)
    get('/api/v1/staff', 'staff', session=session)
    get('/api/v1/organizations/ffffffff-ffff-4fff-bfff-ffffffffffff', 'missing-org', expected=404, session=session)
    result = {'checks': checks, 'httpChecksPassed': len(checks), 'restoredRuns': len(runs),
        'historyRows': len(all_rows), 'currentRows': len(current), 'graphHistoryRows': len(graph),
        'm365Checks': ids, 'informationalOnly': True, 'results': dict(Counter(r['result'] or 'null' for r in graph)),
        'savedReportsDownloaded': downloads, 'weeklyW43Acceptance': False, 'technicalLocalSessionOnly': True,
        'realSsoMfaTested': False, 'm365RequestsMade': False, 'jobsEnabled': False, 'schedulerEnabled': False}
    save('verification-http', result)
    print(json.dumps({k: v for k, v in result.items() if k != 'checks'}))
