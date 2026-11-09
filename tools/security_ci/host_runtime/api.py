"""HTTPS requests against only the harness's published loopback port."""
from datetime import datetime, timedelta, timezone
import hashlib
import http.cookiejar
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from resources import require


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs): return None


class Api:
    def __init__(self, url, ca, deadline=None):
        endpoint = urllib.parse.urlsplit(url)
        require(endpoint.hostname == '127.0.0.1' and endpoint.scheme == 'https', 'loopback_https_required')
        self.url, self.csrf, self.deadline = url, None, deadline or time.monotonic() + 300
        context = ssl.create_default_context(cafile=str(ca)); context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.cookies), urllib.request.ProxyHandler({}), NoRedirects())

    def request(self, method, path, body=None, *, status=200, headers=None, raw=False):
        require(path.startswith('/') and not path.startswith('//'), 'local_api_path_required')
        data = None if body is None else json.dumps(body, separators=(',', ':')).encode()
        values = {'Content-Type': 'application/json'}
        if self.csrf is not None: values['X-CSRF-Token'] = self.csrf
        values.update(headers or {})
        request = urllib.request.Request(self.url + path, data=data, method=method, headers=values)
        try:
            remaining = self.deadline - time.monotonic(); require(remaining > 0, 'runtime_api_deadline')
            with self.opener.open(request, timeout=min(15, remaining)) as response:
                code, answer = response.status, response.read(2*1024*1024)
        except urllib.error.HTTPError as error: code, answer = error.code, error.read(65536)
        require(code == status, 'api_' + str(code) + '_expected_' + str(status) + '_' + path.split('?')[0])
        return answer if raw else json.loads(answer)

    def ready(self, timeout=40):
        until = min(time.monotonic() + timeout, self.deadline)
        while True:
            try:
                require(self.request('GET', '/health') == {'status': 'ok'}, 'testing_health_failed')
                return
            except (OSError, urllib.error.URLError, ValueError):
                if time.monotonic() >= until: raise ValueError('testing_container_not_healthy')
                time.sleep(.2)

    def login(self):
        result = self.request('POST', '/auth/dev/login', {'entraUserId': str(uuid.uuid4()),
            'displayName': 'Synthetic image runtime', 'roles': ['Admin']})
        self.csrf = result['csrfToken']

    def seed(self):
        orgs = [self.request('POST', '/api/v1/organizations', {'name': 'Synthetic image runtime ' + name,
            'timezone': 'UTC', 'reportLanguage': 'en'}, status=201)['id'] for name in ('A', 'B')]
        path = '/api/v1/organizations/' + orgs[0]
        policies = self.request('GET', path + '/policy-revisions')['items']
        configuration = policies[0]['configuration']
        # A new organization starts with the core checks; WIN-025 is outside the core and is switched on with a reason.
        require('WIN-025' not in configuration['activeCheckIds'], 'credential_check_outside_core_expected')
        configuration['activeCheckIds'].append('WIN-025')
        configuration['checks']['WIN-025']['enabledReason'] = 'Synthetic image runtime check'
        configuration['checks']['WIN-025']['assessmentMode'] = 'assessed'
        configuration['checks']['WIN-025']['parameters']['requireLsaProtection'] = True
        changed = self.request('POST', path + '/policy-revisions', {'configuration': configuration},
            status=201, headers={'If-Match': '"1"'})
        require(changed['version'] == 2, 'actual_policy_revision_failed')
        profiles = self.request('GET', path + '/external-checks/managed-profiles')
        require(profiles == {'enabled': False, 'profiles': []}, 'emergency_managed_disabled_failed')
        return orgs

    def report(self, org):
        # The preceding completed UTC week. No clock injection into the actual entrypoint.
        today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        end = today - timedelta(days=today.weekday()); start = end - timedelta(days=7)
        path = '/api/v1/organizations/' + org + '/reports'
        value = self.request('POST', path, {'periodStart': start.isoformat(), 'periodEnd': end.isoformat(),
                                           'format': 'html', 'kind': 'weekly'}, status=202)
        until = time.monotonic() + 60
        while True:
            row = next(row for row in self.request('GET', path)['items'] if row['id'] == value['id'])
            if row['state'] == 'ready': break
            require(row['state'] != 'failed' and time.monotonic() < until, 'actual_report_job_failed_or_timed_out')
            time.sleep(.2)
        html = self.request('GET', path + '/' + row['id'] + '/download', raw=True)
        require(b'<!doctype html>' in html.lower() and len(html) > 1000, 'rendered_report_required')
        return row['id'], hashlib.sha256(html).hexdigest()
