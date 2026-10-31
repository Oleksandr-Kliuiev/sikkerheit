"""Separate authenticated pre-admission/release frames. A grant's ten-second expiry is immutable."""
import hashlib
import hmac
import time
import uuid

from normalizer_protocol import decode, encode, signature, digest, DIGEST, ProtocolFailure
from transport_slots import TOKEN

REQUEST = 'sikkerheit-transport-admission-request-v1'
RECEIPT = 'sikkerheit-transport-admission-receipt-v1'


def unpack(data, key, images, now=None):
    now = int(time.time()) if now is None else now
    value = decode(data, ('protocol', 'requestId', 'expiresAt', 'operation', 'imageId', 'admissionBinding', 'token', 'signature'))
    try:
        if value['protocol'] != REQUEST or str(uuid.UUID(value['requestId'])) != value['requestId'] \
                or type(value['expiresAt']) is not int or not now < value['expiresAt'] <= now + 5 \
                or value['operation'] not in ('admit', 'release') or value['imageId'] not in images \
                or not DIGEST.fullmatch(value['admissionBinding']) or not DIGEST.fullmatch(value['signature']) \
                or (value['token'] is not None if value['operation'] == 'admit'
                    else not isinstance(value['token'], str) or not TOKEN.fullmatch(value['token'])):
            raise ValueError()
        fields = (REQUEST, value['requestId'], value['operation'], value['expiresAt'], value['imageId'],
                  value['admissionBinding'], value['token'] or '-')
        if not hmac.compare_digest(signature(key, fields), value['signature']): raise ValueError()
        return value
    except (ValueError, TypeError, AttributeError):
        raise ProtocolFailure('invalid_transport_admission') from None


def receipt(data, request, key, capacity, status, grant=None):
    token = grant.token if grant is not None else None
    expires = grant.expires_at if grant is not None else 0
    token_hash = hashlib.sha256(token.encode('ascii')).hexdigest() if token is not None else '-'
    fields = (RECEIPT, request['requestId'], digest(data), request['operation'], status, request['imageId'],
              request['admissionBinding'], capacity, expires, token_hash)
    return encode(dict(zip(('protocol', 'requestId', 'requestSha256', 'operation', 'status', 'imageId', 'admissionBinding',
                            'capacity', 'grantExpiresAt', 'tokenSha256'), fields), token=token, signature=signature(key, fields)))
