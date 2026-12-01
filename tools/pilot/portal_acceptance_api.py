"""Role/CSRF/report acceptance through the real API, only on the disposable local database."""
from collections import Counter
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

from portal_acceptance_lab import ROOT, WORK, LAB, context

ORG = '/api/v1/organizations/01a16311-1796-750c-907d-f878392c5bb2'


class Acceptance:
    def __init__(self):
        port = json.loads((LAB / 'lab-identity.json').read_text())['port']
        self.origin = 'http://127.0.0.1:' + str(port)
        self.sessions = json.loads((LAB / 'lab-sessions.json').read_text())
        self.results = []

    def request(self, role, method, path, expected, name, body=None, csrf=True, spoof=False):
        headers = {'Host':'sikkerheit.vardahei.tech','Accept-Language':'nb'}
        if role:
            headers['Cookie'] = '__Host-sikkerheit-session=' + self.sessions[role]['session']
            if csrf: headers['X-CSRF-Token'] = self.sessions[role]['csrf']
        if spoof: headers['X-Role'] = 'Admin'
        if body is not None: headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(self.origin + path, method=method, headers=headers,
            data=json.dumps(body).encode() if body is not None else None)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req,timeout=60) as response:
                status, content, response_headers = response.status, response.read(), dict(response.headers)
        except urllib.error.HTTPError as response:
            status, content, response_headers = response.code, response.read(), dict(response.headers)
        row = {'name':name,'role':role,'method':method,'status':status,'expected':expected,'sha256':hashlib.sha256(content).hexdigest()}
        self.results.append(row)
        evidence = WORK / ('api-' + name + '.private')
        if evidence.exists():
            import time
            evidence = WORK / ('api-' + name + '-' + str(time.time_ns()) + '.private')
        with evidence.open('xb') as out: out.write(content)
        if status != expected:
            (WORK / 'api-partial-results.private.json').write_text(json.dumps(self.results,indent=2))
            raise ValueError('acceptance_failed_' + name + '_' + str(status))
        return content, response_headers


def roles():
    t = Acceptance()
    t.request(None,'GET',ORG + '/assessments',401,'unauthenticated')
    for role in ['Admin','Technician','Reader','NoRole']:
        allowed = role != 'NoRole'
        for path,name in [('/api/v1/me','me'),(ORG,'organization'),(ORG+'/assessments?limit=100','assessments'),
                          (ORG+'/policy-revisions','policy'),(ORG+'/reports','reports'),(ORG+'/collection-runs','runs')]:
            content,_ = t.request(role,'GET',path,200 if allowed else 403,role+'-'+name)
            if name == 'assessments' and allowed:
                items = json.loads(content)['items']; graph = [x for x in items if x['checkId'].startswith('M365-')]
                if len(graph)!=63 or any(x['assessmentMode']!='informational' or x['result'] is not None for x in graph):
                    raise ValueError('informational_data_changed')
        t.request(role,'GET',ORG+'/audit-events',200 if role=='Admin' else 403,role+'-audit')
        # Invalid bodies prove the authorization boundary without changing customer/policy data.
        t.request(role,'POST','/api/v1/organizations',422 if role=='Admin' else 403,role+'-create-org',{})
        t.request(role,'POST',ORG+'/policy-revisions',428 if role=='Admin' else 403,role+'-write-policy',{})
        current = {'periodStart':'2026-10-19T00:00:00+02:00','periodEnd':'2026-10-26T00:00:00+01:00','format':'html'}
        t.request(role,'POST',ORG+'/reports',422 if role in ['Admin','Technician'] else 403,role+'-unfinished-report',current)
    completed = {'periodStart':'2026-10-12T00:00:00+02:00','periodEnd':'2026-10-19T00:00:00+02:00','format':'html'}
    t.request('Admin','POST',ORG+'/reports',403,'csrf-missing',completed,csrf=False)
    t.request('Reader','POST','/api/v1/organizations',403,'reader-cannot-spoof-role',{},spoof=True)
    reports = {}
    for role in ['Admin','Technician']:
        body = completed if role=='Admin' else {'periodStart':'2026-10-05T00:00:00+02:00','periodEnd':'2026-10-12T00:00:00+02:00','format':'html'}
        content,_ = t.request(role,'POST',ORG+'/reports',202,role+'-queue-completed-report',body)
        reports[role] = json.loads(content)['id']
    content,_ = t.request('Admin','GET',ORG+'/assessments?limit=100',200,'final-assessments')
    items = json.loads(content)['items']; graph = [x for x in items if x['checkId'].startswith('M365-')]
    result = {'checks':t.results,'roleChecksPassed':len(t.results),'m365Counts':dict(Counter(x['checkId'] for x in graph)),
              'informationalOnly':True,'productionRoleAssignmentsChanged':False,'reports':reports}
    (WORK/'api-roles.json').write_text(json.dumps(result,indent=2))
    print(json.dumps({k:v for k,v in result.items() if k!='checks'}))


def reports(generate=True):
    saved = json.loads((WORK/'api-roles.json').read_text())
    if generate:
        for report in saved['reports'].values():
            subprocess.run(['python3',str(ROOT/'tools/pilot/portal_acceptance_probe.py'),'generate',report],check=True)
    t = Acceptance()
    for role in ['Admin','Technician','Reader']:
        report_id = saved['reports']['Admin']
        body,headers = t.request(role,'GET',ORG+'/reports/'+report_id+'/download',200,role+'-download')
        lower = {k.lower():v for k,v in headers.items()}
        if (lower.get('x-content-type-options')!='nosniff' or lower.get('cache-control')!='private, no-store'
            or 'sandbox' not in lower.get('content-security-policy','') or 'attachment;' not in lower.get('content-disposition','')):
            raise ValueError('report_headers')
        if role=='Admin':
            with (WORK/'completed-week42.private.html').open('xb') as out: out.write(body)
        t.request(role,'GET','/api/v1/organizations/ffffffff-ffff-4fff-bfff-ffffffffffff/reports/'+report_id+'/download',404,role+'-foreign-report')
    t.request('NoRole','GET',ORG+'/reports/'+saved['reports']['Admin']+'/download',403,'NoRole-download')
    (WORK/'api-report-downloads.json').write_text(json.dumps({'checks':t.results,'passed':True},indent=2))
    print(json.dumps({'downloadChecksPassed':len(t.results),'securityHeadersVerified':True,'productionReportsCreated':False}))


if __name__ == '__main__':
    os.umask(0o077)
    {'roles':roles,'reports':reports}[sys.argv[1]]()
