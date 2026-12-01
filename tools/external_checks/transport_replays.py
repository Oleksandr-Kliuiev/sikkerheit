"""Consume a lease-bound transport request durably before any container effect."""
import json
import os
from pathlib import Path
import uuid

from normalizer_protocol import decode, DIGEST, ProtocolFailure
from normalizer_service import private_file


def consume(owner, binding, expires, now):
    if owner.fd is None or owner.current is None or not DIGEST.fullmatch(binding):
        raise ProtocolFailure('managed_transport_owner_required')
    path = owner.directory / 'requests.json'
    entries = {}
    if path.exists() or path.is_symlink():
        value = decode(private_file(path), ('schemaVersion', 'bindings'))
        if value['schemaVersion'] != 'sikkerheit-transport-replays-v1' or not isinstance(value['bindings'], dict) \
                or len(value['bindings']) > 1024:
            raise ProtocolFailure('invalid_transport_replays')
        for key, expiry in value['bindings'].items():
            if not DIGEST.fullmatch(key) or type(expiry) is not int or expiry > now + 90:
                raise ProtocolFailure('invalid_transport_replays')
            if expiry > now: entries[key] = expiry
    if binding in entries or len(entries) >= 1024:
        raise ProtocolFailure('replayed_transport_request')
    entries[binding] = expires
    temporary = owner.directory / ('requests-' + uuid.uuid4().hex + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(json.dumps({'schemaVersion': 'sikkerheit-transport-replays-v1', 'bindings': entries},
                                    separators=(',', ':')).encode())
            stream.flush(); os.fsync(fd)
        os.replace(temporary, path)
        directory = os.open(owner.directory, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        os.close(fd); temporary.unlink(missing_ok=True)
