"""Extract exact expiry from ephemeral scanner PEMs, binding each timestamp to DER SHA-256."""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import ssl
import stat
import time

from containers import bounded
from transport_adapter.protocol import InvalidTransportOutput

PEM = re.compile(rb'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----')


def collect(root, deadline=None):
    root = Path(root)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise InvalidTransportOutput()
    result = {}
    scanned_bytes = 0
    count = 0
    for path in sorted(root.rglob('*')):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > 262144:
            continue
        count += 1; scanned_bytes += info.st_size
        if count > 512 or scanned_bytes > 16777216: raise InvalidTransportOutput()
        data = path.read_bytes()
        for match in PEM.finditer(data):
            try:
                der = ssl.PEM_cert_to_DER_cert(match[0].decode('ascii'))
            except (ValueError, ssl.SSLError): raise InvalidTransportOutput() from None
            if len(der) > 65536: raise InvalidTransportOutput()
            digest = hashlib.sha256(der).hexdigest()
            if digest in result: continue
            if len(result) >= 32: raise InvalidTransportOutput()
            remaining = 2 if deadline is None else min(2, deadline - time.monotonic())
            if remaining <= 0: raise InvalidTransportOutput()
            measured = bounded(['/usr/bin/openssl', 'x509', '-inform', 'DER', '-noout', '-enddate'],
                               data=der, timeout=remaining, maximum=65536)
            if measured['code'] != 0: raise InvalidTransportOutput()
            try:
                text = measured['stdout'].decode('ascii').strip()
                if not text.startswith('notAfter='): raise ValueError()
                value = datetime.strptime(text.removeprefix('notAfter='), '%b %d %H:%M:%S %Y %Z')
            except (ValueError, UnicodeError): raise InvalidTransportOutput() from None
            result[digest] = value.replace(tzinfo=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    return result
