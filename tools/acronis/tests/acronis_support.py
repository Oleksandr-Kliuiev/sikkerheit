"""Synthetic Acronis fixtures. Every test denies DNS and socket connections."""
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools/acronis'))
import client
import collect as adapter
import save_credentials
import settings

NOW = datetime(2026, 10, 20, 12, tzinfo=timezone.utc)
SECRET = 'synthetic-secret-CANARY-never-log-7391'
TOKEN = 'synthetic.access.token.CANARY-5281'
PRIVATE = 'SENSITIVE-raw-name-mailbox-and-context-6629'
CREDENTIALS = {'clientId': '44444444-4444-4444-8444-444444444444', 'clientSecret': SECRET}
OTHER = '55555555-5555-4555-8555-555555555555'


def config(enabled=True, restore=False):
    result = json.loads((ROOT / 'tools/acronis/config.example.json').read_text())
    for key in ('enabled', 'readOnlyAccessConfirmed', 'mappingConfirmed'):
        result[key] = enabled
    if restore:
        result['workloads'][0]['restoreTests'] = [
            {'taskId': '91', 'taskType': 'UserMailboxRestore',
             'verifiedAt': '2026-10-20T11:30:00Z', 'verificationResult': 'success'}]
    return result


def task(identity=1, kind='UserMailboxBackup', state='completed', code='ok', **changes):
    conf = config()
    result = {'id': identity, 'type': kind, 'state': state,
        'tenant': {'uuid': conf['acronisTenantId']},
        'resource': {'id': conf['workloads'][0]['resourceId'], 'name': PRIVATE},
        'enqueuedAt': '2026-10-20T08:00:00Z', 'startedAt': '2026-10-20T09:00:00Z',
        'result': {'code': code, 'payload': {'private': PRIVATE}}, 'context': {'private': PRIVATE}}
    if state == 'completed':
        result['completedAt'] = '2026-10-20T10:00:00Z'
    result.update(changes)
    return result


def page(items=None, after=None, nested=False):
    result = {'items': [] if items is None else items}
    cursors = {'after': after} if after is not None else {'before': 'opaque-before'}
    result.update({'paging': {'cursors': cursors}} if nested else {'cursors': cursors})
    return result


def resource(conf=None, index=0):
    conf = config() if conf is None else conf
    return {'id': conf['workloads'][index]['resourceId'], 'tenant_id': conf['acronisTenantId'],
            'name': PRIVATE, 'attributes': {'mustNotPersist': PRIVATE}}


def token_response(**changes):
    return {'access_token': TOKEN, 'token_type': 'bearer', 'scope': ' '.join(settings.SCOPES), **changes}


class Response:
    def __init__(self, value=None, status=200, headers=None, raw=None):
        self.status = status
        self.headers = {'Content-Type': 'application/json', **(headers or {})}
        self.body = io.BytesIO(json.dumps(value).encode() if raw is None else raw)

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read1(self, size):
        return self.body.read(size)


class HttpScript:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.connections = []
        self.calls = []

    def __call__(self, host, **kwargs):
        owner = self

        class Connection:
            def __init__(self):
                self.host, self.options, self.closed = host, kwargs, False

            def request(self, method, target, body=None, headers=None):
                owner.calls.append((method, target, body, deepcopy(headers)))

            def getresponse(self):
                if not owner.responses:
                    raise AssertionError('Unexpected mocked HTTP request')
                result = owner.responses.pop(0)
                if isinstance(result, BaseException):
                    raise result
                return result

            def close(self):
                self.closed = True

        connection = Connection()
        self.connections.append(connection)
        return connection


class OfflineCase(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.network_guards = [self.stack.enter_context(patch.object(owner, name,
            side_effect=AssertionError('Network is forbidden in Acronis offline tests')))
            for owner, name in [(socket, 'getaddrinfo'), (socket, 'create_connection'),
                                (socket.socket, 'connect'), (socket.socket, 'connect_ex')]]
        directory = self.stack.enter_context(tempfile.TemporaryDirectory(prefix='sikkerheit-acronis-test-'))
        # macOS /var and /tmp are symlinks. Fixtures use the canonical private directory.
        self.directory = Path(directory).resolve()
        self.directory.chmod(0o700)
        self.stack.enter_context(patch.object(client.time, 'sleep'))

    def tearDown(self):
        for guard in self.network_guards:
            guard.assert_not_called()

    def http(self, *responses):
        script = HttpScript(*responses)
        self.stack.enter_context(patch.object(client.http.client, 'HTTPSConnection', side_effect=script))
        return script

    def private(self, name, value):
        path = self.directory / name
        settings.save_new(path, value)
        return path

    def assert_failure(self, function, code, *args, **kwargs):
        with self.assertRaisesRegex(settings.ReadFailure, '^' + code + '$'):
            function(*args, **kwargs)
