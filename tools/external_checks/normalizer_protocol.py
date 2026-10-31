"""Private authenticated framing. HMAC binds exact bytes; the child never receives the key or envelope."""
import base64
import hashlib
import hmac
import io
import json
import re
import socket
import struct
import time
import uuid

from dns_adapter.protocol import read as read_input, unique_keys, InvalidInput

MAXIMUM = 1500000
REQUEST = 'sikkerheit-dns-normalize-request-v1'
RECEIPT = 'sikkerheit-dns-normalize-receipt-v1'
DIGEST = re.compile(r'^[0-9a-f]{64}$')
IMAGE = re.compile(r'^sha256:[0-9a-f]{64}$')


class ProtocolFailure(Exception):
    pass


def encode(value):
    return json.dumps(value, separators=(',', ':'), allow_nan=False).encode('utf-8')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def signature(key, fields):
    # Fields are fixed ASCII tokens, integers or hashes, never caller text with a newline.
    return hmac.new(key, '\n'.join(map(str, fields)).encode('ascii'), hashlib.sha256).hexdigest()


def decode(data, keys):
    if not 0 < len(data) <= MAXIMUM:
        raise ProtocolFailure('invalid_message')
    try:
        value = json.loads(data, object_pairs_hook=unique_keys)
        if not isinstance(value, dict) or set(value) != set(keys):
            raise ValueError()
        return value
    except (ValueError, TypeError, InvalidInput, RecursionError):
        raise ProtocolFailure('invalid_message') from None


def unpack_request(data, key, approved_images, now=None):
    now = int(time.time()) if now is None else now
    value = decode(data, ('protocol', 'requestId', 'expiresAt', 'imageId', 'executionBinding', 'inputSha256', 'input', 'signature'))
    try:
        if value['protocol'] != REQUEST or str(uuid.UUID(value['requestId'])) != value['requestId'] \
                or type(value['expiresAt']) is not int or not now < value['expiresAt'] <= now + 30 \
                or value['imageId'] not in approved_images or not DIGEST.fullmatch(value['inputSha256']) \
                or not DIGEST.fullmatch(value['executionBinding']) \
                or not DIGEST.fullmatch(value['signature']) or not isinstance(value['input'], str) \
                or len(value['input']) > 1398104:
            raise ValueError()
        expected = signature(key, (REQUEST, value['requestId'], value['expiresAt'], value['imageId'], value['executionBinding'], value['inputSha256']))
        if not hmac.compare_digest(expected, value['signature']):
            raise ValueError()
        raw_input = base64.b64decode(value['input'], validate=True)
        if base64.b64encode(raw_input).decode('ascii') != value['input'] or digest(raw_input) != value['inputSha256']:
            raise ValueError()
        read_input(io.BytesIO(raw_input))
        return value, raw_input
    except (ValueError, TypeError, AttributeError, InvalidInput, RecursionError):
        raise ProtocolFailure('invalid_message') from None


def receipt(data, request, output, key, mode):
    if not 0 < len(output) <= 1048576 or mode not in ('qualification', 'managed'):
        raise ProtocolFailure('invalid_output')
    fields = (RECEIPT, request['requestId'], digest(data), request['imageId'], request['executionBinding'], digest(output), mode)
    return encode(dict(zip(('protocol', 'requestId', 'requestSha256', 'imageId', 'executionBinding', 'outputSha256', 'executionMode'), fields),
                       output=base64.b64encode(output).decode('ascii'), signature=signature(key, fields)))


def receive(connection, deadline):
    def exact(count):
        chunks = bytearray()
        while len(chunks) < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProtocolFailure('read_timeout')
            connection.settimeout(remaining)
            chunk = connection.recv(min(8192, count - len(chunks)))
            if not chunk:
                raise ProtocolFailure('truncated_frame')
            chunks.extend(chunk)
        return bytes(chunks)
    length, = struct.unpack('!I', exact(4))
    if not 0 < length <= MAXIMUM:
        raise ProtocolFailure('invalid_frame')
    return exact(length)


def send(connection, data):
    if not 0 < len(data) <= MAXIMUM:
        raise ProtocolFailure('invalid_frame')
    connection.sendall(struct.pack('!I', len(data)) + data)
