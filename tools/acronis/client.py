"""Acronis HTTPS client with a fixed operation allowlist; no provisioning endpoints."""
import base64
import http.client
import re
import ssl
import time
from urllib.parse import urlencode, urlsplit

from settings import ReadFailure, SCOPES, closed, guid, parse_json

TASKS = '/api/task_manager/v2/tasks'
RESOURCES = '/api/resource_management/v4/resources/'
TOKEN = '/api/2/idp/token'


class Client:
    def __init__(self, config, credentials):
        closed(credentials, 'clientId clientSecret')
        self.client_id = guid(credentials['clientId'])
        self.secret = credentials['clientSecret']
        if not isinstance(self.secret, str) or not 1 <= len(self.secret) <= 4096 \
                or any(ord(c) < 33 or ord(c) > 126 for c in self.secret):
            raise ReadFailure('invalid_client_secret')
        self.host = urlsplit(config['dataCenterUrl']).hostname
        self.token = None
        self.requests = 0
        self.bytes_read = 0
        self.started = time.monotonic()
        self.allowed_get = {RESOURCES + row['resourceId'] for row in config['workloads']}
        self.allowed_get.add(TASKS)
        self.allowed_get.update(TASKS + '/' + proof['taskId'] for row in config['workloads'] for proof in row['restoreTests'])

    def request(self, method, path, query=None):
        if (method, path) != ('POST', TOKEN) and (method != 'GET' or path not in self.allowed_get):
            raise ReadFailure('operation_not_allowed')
        if method == 'POST' and (query is not None or self.token is not None):
            raise ReadFailure('token_operation_not_allowed')
        remaining = 240 - (time.monotonic() - self.started)
        if self.requests >= 500 or remaining <= 0:
            raise ReadFailure('request_or_time_budget')
        if self.requests:
            time.sleep(0.1)
        self.requests += 1
        headers = {'Accept': 'application/json', 'User-Agent': 'Sikkerheit-acronis-readonly/0.3.3'}
        body = None
        if method == 'POST':
            basic = base64.b64encode((self.client_id + ':' + self.secret).encode('ascii')).decode('ascii')
            headers.update({'Authorization': 'Basic ' + basic, 'Content-Type': 'application/x-www-form-urlencoded'})
            body = urlencode({'grant_type': 'client_credentials', 'scope': ' '.join(SCOPES)})
        else:
            if self.token is None:
                raise ReadFailure('authentication_required')
            headers['Authorization'] = 'Bearer ' + self.token
        tls = ssl.create_default_context()
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        connection = http.client.HTTPSConnection(self.host, timeout=min(20, remaining), context=tls)
        try:
            target = path + ('?' + urlencode(query, doseq=True) if query else '')
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            if response.status != 200:
                # No response body, Location, exception text or Retry-After is logged or followed.
                raise ReadFailure('http_' + str(response.status))
            if response.getheader('Content-Type', '').split(';')[0].strip().lower() != 'application/json' \
                    or response.getheader('Content-Encoding', 'identity').lower() != 'identity':
                raise ReadFailure('unsupported_response_encoding')
            data = bytearray()
            while True:
                if time.monotonic() - self.started > 240:
                    raise ReadFailure('request_or_time_budget')
                chunk = response.read1(min(65536, 2 * 1024 * 1024 + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                self.bytes_read += len(chunk)
                if len(data) > 2 * 1024 * 1024:
                    raise ReadFailure('response_limit')
                if self.bytes_read > 32 * 1024 * 1024:
                    raise ReadFailure('collection_size_limit')
            return parse_json(data)
        finally:
            connection.close()

    def authenticate(self):
        result = self.request('POST', TOKEN)
        token = result.get('access_token') if isinstance(result, dict) else None
        if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9._~+/-]{1,16384}={0,2}', token) \
                or result.get('token_type', '').lower() != 'bearer':
            raise ReadFailure('invalid_token_response')
        # Some versions omit scope. Inheritance must also be checked by the owner before enabling.
        if 'scope' in result and (not isinstance(result['scope'], str) or not set(result['scope'].split()).issubset(SCOPES)):
            raise ReadFailure('unexpected_token_scope')
        self.token = token

    def get(self, path, query=None):
        return self.request('GET', path, query)

    def clear(self):
        self.token = None
        self.secret = None


def task_pages(client, workload):
    query = {'limit': 100, 'lod': 'full', 'resourceId': workload['resourceId'], 'type': workload['backupTaskTypes']}
    cursor_seen, ids, output = set(), set(), []
    for _ in range(100):
        data = client.get(TASKS, query)
        if not isinstance(data, dict) or not isinstance(data.get('items'), list) or len(data['items']) > 100:
            raise ReadFailure('invalid_tasks_page')
        for row in data['items']:
            if not isinstance(row, dict) or type(row.get('id')) is not int or row['id'] <= 0 or row['id'] in ids:
                raise ReadFailure('invalid_or_duplicate_task')
            ids.add(row['id'])
            output.append(row)
            if len(output) > 10000:
                raise ReadFailure('task_limit')
        # Both forms are documented. Do not accept conflicting cursors or follow URL links.
        direct = data.get('cursors')
        paging = data.get('paging', {})
        if not isinstance(paging, dict):
            raise ReadFailure('invalid_paging')
        nested = paging.get('cursors')
        if direct is not None and nested is not None and direct != nested:
            raise ReadFailure('conflicting_paging')
        cursors = direct if direct is not None else nested
        if not isinstance(cursors, dict):
            raise ReadFailure('paging_metadata_required')
        cursor = cursors.get('after')
        if cursor in (None, ''):
            return output
        if not isinstance(cursor, str) or len(cursor) > 4096 or any(ord(c) < 33 or ord(c) > 126 for c in cursor) \
                or cursor in cursor_seen or not data['items']:
            raise ReadFailure('invalid_or_repeated_cursor')
        cursor_seen.add(cursor)
        query = {'limit': 100, 'after': cursor}
    raise ReadFailure('page_limit')
