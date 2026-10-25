"""Test-only bounded SigV4 client for the fixed B2 synthetic bucket. Never logs signed requests."""
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import ssl
from urllib.parse import quote
import xml.etree.ElementTree as ET

HOST = 's3.eu-central-003.backblazeb2.com'
BUCKET = 'sikkerheit-test-backup-20261018'
REGION = 'eu-central-003'


def xml(data):
    if len(data) > 256 * 1024 or b'\x00' in data or b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise ValueError('Unsafe XML')
    return ET.fromstring(data)


def value(element, name):
    return next((e.text or '' for e in element.iter() if e.tag.rsplit('}', 1)[-1] == name), '')


class Client:
    def __init__(self, key_id, secret):
        self.key_id, self.secret = key_id, secret
        self.last_response = {}

    def request(self, method, key='', query=None, body=b'', headers=None, maximum=1024 * 1024):
        if method not in ('GET', 'PUT', 'DELETE', 'HEAD'):
            raise ValueError('Unsupported synthetic operation')
        self.last_response = {'method': method, 'requestStarted': True}
        path = '/' + BUCKET + ('/' + quote(key, safe='/-_.~') if key else '')
        query_string = '&'.join(quote(k, safe='-_.~') + '=' + quote(v, safe='-_.~') for k, v in sorted((query or {}).items()))
        now = datetime.now(timezone.utc)
        day, stamp = now.strftime('%Y%m%d'), now.strftime('%Y%m%dT%H%M%SZ')
        digest = hashlib.sha256(body).hexdigest()
        fields = {'host': HOST, 'x-amz-date': stamp, 'x-amz-content-sha256': digest,
                  **{k.lower(): v.strip() for k, v in (headers or {}).items()}}
        if any(k.lower() in ('authorization', 'host', 'x-amz-date', 'x-amz-content-sha256') for k in (headers or {})):
            raise ValueError('Reserved header override')
        names = ';'.join(sorted(fields))
        canonical = method + '\n' + path + '\n' + query_string + '\n' + ''.join(
            k + ':' + fields[k] + '\n' for k in sorted(fields)) + '\n' + names + '\n' + digest
        scope = day + '/' + REGION + '/s3/aws4_request'
        signing = ('AWS4' + self.secret).encode()
        for part in (day, REGION, 's3', 'aws4_request'):
            signing = hmac.new(signing, part.encode(), hashlib.sha256).digest()
        signature = hmac.new(signing, ('AWS4-HMAC-SHA256\n' + stamp + '\n' + scope + '\n'
            + hashlib.sha256(canonical.encode()).hexdigest()).encode(), hashlib.sha256).hexdigest()
        fields['authorization'] = 'AWS4-HMAC-SHA256 Credential=' + self.key_id + '/' + scope + ', SignedHeaders=' + names + ', Signature=' + signature
        connection = http.client.HTTPSConnection(HOST, timeout=30, context=ssl.create_default_context())
        try:
            connection.request(method, path + ('?' + query_string if query_string else ''), body, fields)
            response = connection.getresponse()
            self.last_response['httpStatus'] = response.status
            content = response.read(maximum + 1)
            if len(content) > maximum:
                raise ValueError('Oversized synthetic response')
            if response.status >= 400:
                try:
                    code = value(xml(content), 'Code')
                except (ValueError, ET.ParseError):
                    code = ''
                known = {'AccessDenied', 'NotImplemented', 'InvalidArgument', 'InvalidRequest', 'SignatureDoesNotMatch',
                         'BadDigest', 'NoSuchKey', 'PreconditionFailed', 'MissingContentLength', 'NotSupported'}
                self.last_response['errorCode'] = code if code in known else 'unclassified_provider_error'
            return response.status, {k.lower(): v for k, v in response.getheaders()}, content
        finally:
            connection.close()
