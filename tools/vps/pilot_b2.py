"""Approved B2 keys; the existing owner key is received only in memory through a loopback form."""
import argparse
import base64
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
from pathlib import Path
import secrets
import ssl
import sys
import threading
from urllib.parse import parse_qs

# The VPS units run with -I, which keeps this directory off sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pilot_common import WORK, B2_BUCKET, B2_ID, PREFIX, is_permanent, plan, private_json, private_write, timestamp
import b2_preflight as b2

READ_OPS = {'b2_authorize_account', 'b2_list_buckets', 'b2_list_file_versions',
            'b2_list_unfinished_large_files', 'b2_list_parts'}
# The 2026-11-01 extension creates new keys beside the originals (their expiry cannot be changed).
OUTPUT, SUFFIX, MAX_DAYS = 'b2', '20261022', 70
RECEIVED, FAILURE = 'b2-request-received.json', 'b2-provision-failure.json'
KINDS = {
    'writer': ['listBuckets', 'listFiles', 'readFiles', 'writeFiles'],
    'recovery': ['listBuckets', 'listFiles', 'readFiles'],
    'monitor': ['listBuckets', 'listFiles', 'readBuckets', 'readBucketEncryption',
                'readBucketRetentions', 'readBucketLifecycleRules'],
}


def request(host, operation, token, payload=None, *, create=False):
    if operation not in READ_OPS and not (create and operation == 'b2_create_key'):
        raise ValueError('operation_refused')
    b2.endpoint('https://' + host, 'native')
    connection = http.client.HTTPSConnection(host, timeout=30, context=ssl.create_default_context())
    try:
        body = json.dumps(payload).encode() if payload is not None else None
        connection.request('POST' if body else 'GET', '/b2api/v4/' + operation, body,
                           {'Authorization': token, 'Content-Type': 'application/json'})
        response = connection.getresponse()
        data = response.read(4 * 1024 * 1024 + 1)
        if response.status != 200 or len(data) > 4 * 1024 * 1024:
            raise ValueError('b2_' + operation + '_http_' + str(response.status))
        return json.loads(data)
    finally:
        connection.close()


def authorize(key):
    token = 'Basic ' + base64.b64encode((key['keyId'] + ':' + key['applicationKey']).encode()).decode()
    return request('api.backblazeb2.com', 'b2_authorize_account', token)


def check_child(auth, kind):
    storage = auth['apiInfo']['storageApi']
    b2.endpoint(storage['apiUrl'], 'native')
    b2.endpoint(storage['s3ApiUrl'], 's3')
    allowed = storage['allowed']
    expected = None if kind == 'monitor' else [{'id': B2_ID, 'name': B2_BUCKET}]
    if (set(allowed['capabilities']) != set(KINDS[kind])
            or allowed.get('buckets') != expected
            or allowed.get('namePrefix') != (None if kind == 'monitor' else PREFIX)):
        raise ValueError('b2_child_scope_mismatch')
    return storage


def expiry_matches(key, deadline):
    """A permanent key must come back without an expiry; a dated key must expire when it was asked to."""
    expires = key.get('expirationTimestamp')
    if deadline is None:
        return expires is None
    return type(expires) is int and abs(expires / 1000 - deadline.timestamp()) <= 30


def key_terms():
    value = plan()
    if is_permanent(value):
        return 'writer/monitor и read-only recovery без срока действия'
    return 'writer/monitor до ' + value['endsAt'][:10] + ' и read-only recovery до ' + value['recoveryUntil'][:10]


def provision(key_id, key_secret, progress=None):
    progress = {} if progress is None else progress
    progress['phase'] = 'owner_authorization'
    value = plan()
    output = WORK / OUTPUT
    output.mkdir(mode=0o700, exist_ok=False)
    auth = authorize({'keyId': key_id, 'applicationKey': key_secret})
    storage = auth['apiInfo']['storageApi']
    if 'writeKeys' not in storage['allowed']['capabilities']:
        raise ValueError('existing_owner_key_needs_writeKeys')
    host = b2.endpoint(storage['apiUrl'], 'native')
    b2.endpoint(storage['s3ApiUrl'], 's3')
    buckets = request(host, 'b2_list_buckets', auth['authorizationToken'], {'accountId': auth['accountId']})['buckets']
    bucket = next(x for x in buckets if x['bucketId'] == B2_ID and x['bucketName'] == B2_BUCKET)
    if (bucket['bucketType'] != 'allPrivate' or bucket['lifecycleRules'] != []
            or (bucket.get('defaultServerSideEncryption', {}).get('value') or {}) != {'algorithm': 'AES256', 'mode': 'SSE-B2'}
            or not (bucket.get('fileLockConfiguration', {}).get('value') or {}).get('isFileLockEnabled')):
        raise ValueError('bucket_protection_mismatch')
    private_write(output / 'bucket-readback.json', {'bucket': B2_BUCKET, 'private': True,
                  'keepAllVersions': True, 'encryption': 'SSE-B2', 'objectLock': True, 'bucketCount': len(buckets)})
    for kind, capabilities in KINDS.items():
        progress['phase'] = kind + '_creation'
        deadline = None if is_permanent(value) else timestamp(value['recoveryUntil'] if kind == 'recovery' else value['endsAt'])
        payload = {'accountId': auth['accountId'], 'keyName': 'sikkerheit-company-pilot-' + kind + '-' + SUFFIX,
                   'capabilities': capabilities}
        if deadline is not None:
            seconds = int((deadline - datetime.now(timezone.utc)).total_seconds())
            if not 300 < seconds <= MAX_DAYS * 86400:
                raise ValueError('key_duration_refused')
            # B2 refuses more than 1000 days here; leaving the field out makes a key that never expires.
            payload['validDurationInSeconds'] = seconds
        if kind != 'monitor':
            payload.update(bucketIds=[B2_ID], namePrefix=PREFIX)
        private_write(output / (kind + '.attempt.json'), {'payload': payload, 'secretRecorded': False})
        key = request(host, 'b2_create_key', auth['authorizationToken'], payload, create=True)
        # Save the only returned secret before readback; never retry a lost create response.
        credential = {'keyId': key['applicationKeyId'], 'applicationKey': key['applicationKey'],
                      'bucket': B2_BUCKET, 'prefix': None if kind == 'monitor' else PREFIX,
                      'endpoint': storage['s3ApiUrl'], 'expiresAt': deadline.isoformat() if deadline else None}
        if deadline is None:
            credential['permanent'] = True
        private_write(output / (kind + '.json'), credential)
        if (set(key['capabilities']) != set(capabilities)
                or key.get('bucketIds') != (None if kind == 'monitor' else [B2_ID])
                or key.get('namePrefix') != (None if kind == 'monitor' else PREFIX)
                or not expiry_matches(key, deadline)):
            raise ValueError('created_key_scope_mismatch')
        check_child(authorize(credential), kind)
        private_write(output / (kind + '.verified.json'), {'scopeVerified': True, 'expiresAt': credential['expiresAt'],
                      'neverExpires': deadline is None, 'capabilities': capabilities, 'prefix': credential['prefix'],
                      'credentialOnVps': False})
    private_write(output / 'complete.json', {'created': list(KINDS), 'masterStored': False, 'bucketModified': False})
    progress.update(phase='complete', complete=True)


def serve():
    plan()
    nonce = secrets.token_urlsafe(32)
    form_token = secrets.token_urlsafe(32)
    submission = threading.Lock()
    progress = {'phase': 'waiting_for_owner'}

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *_):
            pass

        def reply(self, status, body):
            self.send_response(status)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            # Chrome sends Origin: null on POST when the source uses no-referrer.
            # Keep the same-origin check and never send a referrer off this Mac.
            self.send_header('Referrer-Policy', 'same-origin')
            self.send_header('Content-Security-Policy', "default-src 'none'; form-action 'self'; frame-ancestors 'none'; style-src 'unsafe-inline'")
            self.send_header('Content-Length', str(len(body.encode())))
            self.end_headers()
            self.wfile.write(body.encode())
            self.close_connection = True

        def do_GET(self):
            if self.path == '/' + nonce + '/check' and self.headers.get('Host') == origin.split('://')[1]:
                self.reply(200, '<!doctype html><html lang="ru"><meta charset="utf-8">'
                           '<title>Sikkerheit — проверка формы</title><h1>Проверка отправки формы</h1>'
                           '<p>Без ключей и обращений к B2.</p><form method="post">'
                           '<input type="hidden" name="formToken" value="' + form_token + '">'
                           '<button>Проверить отправку</button></form></html>')
                return
            if self.path == '/' + nonce + '/status' and self.headers.get('Host') == origin.split('://')[1]:
                title = 'Готово' if progress.get('complete') else 'Остановлено' if progress.get('failed') else 'Создание доступов'
                refresh = '' if progress.get('complete') or progress.get('failed') else '<meta http-equiv="refresh" content="3">'
                self.reply(200, '<!doctype html><html lang="ru"><meta charset="utf-8"><title>Sikkerheit — B2</title>'
                           + refresh + '<h1>' + title + '</h1><p>Шаг: ' + progress['phase'] + '</p>'
                           '<p>Master не сохраняется. Повторно отправлять форму не нужно.</p></html>')
                return
            if self.path != '/' + nonce or self.headers.get('Host') != origin.split('://')[1]:
                self.reply(404, 'Not found')
                return
            self.reply(200, '<!doctype html><html lang="ru"><meta charset="utf-8">'
                       '<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sikkerheit — B2</title>'
                       '<style>*{box-sizing:border-box}body{margin:0;padding:32px 16px;background:#f5f7fa;color:#182338;'
                       'font:16px/1.5 system-ui,sans-serif}main{max-width:640px;margin:0 auto;padding:24px;'
                       'background:#fff;border:1px solid #ccd3df;border-radius:8px;overflow-wrap:anywhere}'
                       'h1{font-size:24px;line-height:32px;margin:0 0 24px}p{margin:0 0 16px}'
                       'form{margin-top:32px}label{display:grid;gap:8px}input{width:100%;min-width:0;'
                       'min-height:48px;border:1px solid #68758b;border-radius:4px;padding:8px;font:inherit}'
                       'button{min-height:48px;max-width:100%;border:0;border-radius:4px;padding:8px 16px;'
                       'background:#174a96;color:white;font:inherit;cursor:pointer}button:hover{background:#103a78}'
                       'input:focus-visible,button:focus-visible{outline:3px solid #4278ca;outline-offset:4px}'
                       '</style><main>'
                       '<h1>Ограниченные доступы B2</h1><p>Только этот Mac (127.0.0.1). '
                       'Введите существующую Master-пару B2. Она используется в памяти для создания '
                       + key_terms() + '; Master не сохраняется.</p>'
                       '<p>Bucket sikkerheit-test-backup-20261018, новый prefix company-m365-pilot-20261022/. '
                       'Нет удаления версий, изменения bucket или платных подписок. Пароль аккаунта и MFA сюда не вводить.</p>'
                       '<form method="post" autocomplete="off">'
                       '<input type="hidden" name="formToken" value="' + form_token + '"><p><label>Master key ID '
                       '<input type="password" name="keyId" required autocomplete="off"></label></p>'
                       '<p><label>Master application key <input type="password" name="keySecret" required autocomplete="off">'
                       '</label></p><button>Создать ограниченные доступы</button></form></main></html>')

        def do_POST(self):
            if (self.path not in {'/' + nonce, '/' + nonce + '/check'} or self.headers.get('Origin') != origin
                    or self.headers.get('Host') != origin.split('://')[1]
                    or self.headers.get('Content-Type') != 'application/x-www-form-urlencoded'):
                self.reply(403, 'Отправка отклонена: откройте форму заново. Ключи не создавались.')
                return
            length = int(self.headers.get('Content-Length', '0'))
            if not 1 <= length <= 8192:
                self.reply(400, 'Invalid request')
                return
            form = parse_qs(self.rfile.read(length).decode(), strict_parsing=True)
            tokens = form.pop('formToken', [])
            if len(tokens) != 1 or not secrets.compare_digest(tokens[0], form_token):
                self.reply(403, 'Отправка отклонена: откройте форму заново. Ключи не создавались.')
                return
            if self.path == '/' + nonce + '/check':
                if form:
                    self.reply(400, 'Invalid request')
                    return
                self.reply(200, '<!doctype html><html lang="ru"><meta charset="utf-8">'
                           '<title>Sikkerheit — форма проверена</title><h1>Отправка работает</h1>'
                           '<p>Проверки адреса, источника и токена формы пройдены. '
                           'Ключи не передавались; обращений к B2 не было.</p></html>')
                return
            if set(form) != {'keyId', 'keySecret'} or any(len(v) != 1 or not v[0] for v in form.values()):
                self.reply(400, 'Invalid request')
                return
            if not submission.acquire(blocking=False):
                self.reply(409, 'Already submitted; do not create keys again.')
                return
            self.reply(202, '<!doctype html><html lang="ru"><meta charset="utf-8"><title>Sikkerheit — B2</title>'
                       '<meta http-equiv="refresh" content="1;url=/' + nonce + '/status">'
                       '<h1>Запрос принят</h1><p>Создание доступов начато. Повторно нажимать кнопку не нужно.</p></html>')
            def work():
                try:
                    private_write(WORK / RECEIVED, {'received': True, 'masterStored': False})
                    provision(form['keyId'][0], form['keySecret'][0], progress)
                    print(json.dumps({'b2Provisioned': True, 'masterStored': False}), flush=True)
                except Exception as error:
                    private_write(WORK / FAILURE, {'errorType': type(error).__name__,
                                  'safeCode': str(error) if isinstance(error, ValueError) and str(error).startswith('b2_') else 'stopped',
                                  'automaticRetryAllowed': False})
                    progress.update(phase='stopped_for_inspection', failed=True)
                    print(json.dumps({'b2Provisioned': False, 'errorType': type(error).__name__}), flush=True)
                finally:
                    form.clear()
            threading.Thread(target=work, daemon=True).start()

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    origin = 'http://127.0.0.1:' + str(server.server_port)
    print(json.dumps({'localOwnerInputUrl': origin + '/' + nonce, 'masterStored': False}), flush=True)
    server.serve_forever()
    server.server_close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--serve-owner-input', action='store_true', required=True)
    parser.add_argument('--extension', action='store_true', help='create new keys for the owner-approved extension')
    parser.add_argument('--permanent', action='store_true', help='create non-expiring keys for permanent operation')
    args = parser.parse_args()
    if args.permanent != is_permanent(plan()):
        raise SystemExit('--permanent must match the plan: run pilot_permanent.py prepare, then pass --permanent')
    if args.permanent:
        OUTPUT, SUFFIX = 'b2-permanent', 'permanent-20261108'
        RECEIVED, FAILURE = 'b2-permanent-request-received.json', 'b2-permanent-provision-failure.json'
    elif args.extension:
        if not (WORK / 'extension/pilot-plan.json').exists():
            raise SystemExit('extension plan missing')
        OUTPUT, SUFFIX, MAX_DAYS = 'b2-extension', '20261101', 100
        RECEIVED, FAILURE = 'b2-extension-request-received.json', 'b2-extension-provision-failure.json'
    serve()
