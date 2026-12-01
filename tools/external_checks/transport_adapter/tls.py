"""Pinned testssl 3.2.4 flat JSON -> closed facts; no raw certificate/DNS/HTTP data leaves the adapter."""
from datetime import datetime, timezone
import ipaddress
import re

from dns_adapter.protocol import name
from transport_adapter.protocol import InvalidTransportOutput, read

CHECKS = ('certificate_chain', 'certificate_hostname', 'certificate_expiry', 'tls_protocols', 'tls_ciphers')
CERT_ID = re.compile(r'(cert_chain_of_trust|cert_trust|cert_notAfter|cert_fingerprintSHA256)( <hostCert#([1-9][0-9]?)>)?\Z')


def host(value):
    try:
        address = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        try: return name(value, target=True)
        except Exception: raise InvalidTransportOutput() from None
    if str(address) != value or '%' in value: raise InvalidTransportOutput()
    return value


def arguments(identity, port, service, *, add_fixture_ca=False):
    host(identity)
    if type(port) is not int or not 1 <= port <= 65535 or service not in ('https', 'tls', 'smtp_starttls', 'imap_starttls') \
            or type(add_fixture_ca) is not bool:
        raise InvalidTransportOutput()
    result = ['--quiet', '--color', '0', '--warnings', 'batch', '--openssl', '/usr/bin/openssl',
              '--nodns', 'none', '--ip', '127.0.0.1', '--connect-timeout', '2', '--openssl-timeout', '3',
              '--debug', '1', '--jsonfile', '/tmp/result.json', '-p', '-S', '-e']
    if add_fixture_ca: result += ['--add-ca', '/tmp/fixture-ca.pem']
    if service in ('smtp_starttls', 'imap_starttls'):
        result += ['--starttls', 'smtp' if service == 'smtp_starttls' else 'imap']
    if service == 'https': result.append('--assume-http')
    target = '[' + identity + ']' if ':' in identity else identity
    result.append(target + ':' + str(port))
    return result


def observed(check, facts):
    return {'checkId': check, 'status': 'observed', 'reasonCode': None, 'facts': facts}


def unavailable(check, unsupported=False):
    return {'checkId': check, 'status': 'unsupported' if unsupported else 'error',
            'reasonCode': 'unsupported' if unsupported else 'tool_error', 'facts': None}


def normalize(raw, identity, address, port, exit_code, *, certificate_dates, cipher_map, enumeration_ran=True):
    host(identity)
    if not isinstance(certificate_dates, dict) or not isinstance(cipher_map, dict): raise InvalidTransportOutput()
    try:
        if str(ipaddress.ip_address(address)) != address or type(port) is not int or not 1 <= port <= 65535 \
                or type(exit_code) is not int or exit_code != 0 or type(enumeration_ran) is not bool:
            raise InvalidTransportOutput()
    except (ValueError, TypeError): raise InvalidTransportOutput() from None
    values = read(raw)
    if not isinstance(values, list) or not values: raise InvalidTransportOutput()
    rows = {}
    for row in values:
        # Upstream emits this fixed engine-capability warning before initializing NODE/PORT.
        # It is not target evidence and must never relax binding for any measurement row.
        if isinstance(row, dict) and row.get('id') == 'engine_problem' and row.get('ip') == '/':
            if row != {'id': 'engine_problem', 'ip': '/', 'port': '443', 'severity': 'WARN',
                       'finding': 'No engine or GOST support via engine with your /usr/bin/openssl'}:
                raise InvalidTransportOutput()
            continue
        if not isinstance(row, dict) or not {'id', 'ip', 'port', 'severity', 'finding'} <= row.keys() \
                or row.keys() - {'id', 'ip', 'port', 'severity', 'finding', 'cve', 'cwe', 'hint'} \
                or not all(isinstance(v, str) for v in row.values()) \
                or row['ip'] not in (identity + '/' + address, '[' + identity + ']/' + address) \
                or row['port'] != str(port) or not 1 <= len(row['id']) <= 256 \
                or row['severity'] not in ('OK', 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'WARN', 'FATAL'):
            raise InvalidTransportOutput()
        rows.setdefault(row['id'], []).append(row)
    footer = rows.get('scanTime', [])
    if len(footer) != 1 or footer[0]['severity'] != 'INFO' or not re.fullmatch(r'[1-9][0-9]{0,3}', footer[0]['finding']):
        raise InvalidTransportOutput()
    certs = {}
    for key, items in rows.items():
        match = CERT_ID.fullmatch(key)
        if match:
            certs.setdefault(match[2] or '', {})[match[1]] = items
    cert_complete = bool(certs) and not ('' in certs and len(certs) > 1)
    def certificate_values(field, parser):
        if not cert_complete: return None
        output = []
        for bundle in certs.values():
            items = bundle.get(field, [])
            if len(items) != 1: return None
            value = parser(items[0], bundle)
            if value is None: return None
            output.append(value)
        return output
    def chain(row, _):
        text = row['finding'].strip()
        if row['severity'] == 'OK' and text == 'passed.': return True
        if row['severity'] == 'CRITICAL' and text.startswith(('failed ', 'Some certificate trust checks failed', 'Issuer removed')):
            return False
        return None
    def hostname(row, _):
        if row['severity'] == 'OK' and row['finding'].startswith(('Ok via SAN', 'Ok via CN wildcard and SAN')): return True
        if row['severity'] == 'HIGH' and row['finding'].startswith('certificate does not match supplied URI'): return False
        return None
    def expiry(row, bundle):
        fingerprints = bundle.get('cert_fingerprintSHA256', [])
        if len(fingerprints) != 1: return None
        digest = fingerprints[0]['finding'].lower()
        if not re.fullmatch('[0-9a-f]{64}', digest): return None
        text = certificate_dates.get(digest)
        if not isinstance(text, str): return None
        try:
            value = datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        except ValueError: return None
        # Upstream drops seconds. Never invent :00 or bind a different certificate's precise timestamp.
        if row['finding'] != value.strftime('%Y-%m-%d %H:%M'): return None
        return text
    chains = certificate_values('cert_chain_of_trust', chain)
    hosts = certificate_values('cert_trust', hostname)
    dates = certificate_values('cert_notAfter', expiry)
    output = [observed('certificate_chain', {'trusted': all(chains)}) if chains is not None else unavailable('certificate_chain'),
              observed('certificate_hostname', {'matches': all(hosts)}) if hosts is not None else unavailable('certificate_hostname'),
              observed('certificate_expiry', {'notAfter': min(dates)}) if dates is not None else unavailable('certificate_expiry')]
    protocols = {}
    for key, field in [('TLS1', 'tls10'), ('TLS1_1', 'tls11'), ('TLS1_2', 'tls12'), ('TLS1_3', 'tls13')]:
        items = rows.get(key, [])
        value = None
        if len(items) == 1 and items[0]['severity'] not in ('WARN', 'FATAL'):
            text = items[0]['finding']
            if text in ('offered', 'offered (deprecated)', 'offered with final'): value = True
            elif text in ('not offered', 'not offered + downgraded to weaker protocol'): value = False
        protocols[field] = value
    output.append(observed('tls_protocols', protocols) if all(v is not None for v in protocols.values()) else unavailable('tls_protocols'))
    ciphers = [(key, items) for key, items in rows.items() if key.startswith('cipher_')]
    weak = 0
    valid = enumeration_ran and bool(ciphers)
    for key, items in ciphers:
        mapping = cipher_map.get(key)
        if len(items) != 1 or not isinstance(mapping, dict) or type(mapping.get('weak')) is not bool:
            valid = False; continue
        row = items[0]; fields = row['finding'].split()
        if row['severity'] != 'INFO' or len(fields) < 3 or fields[0] != key.removeprefix('cipher_') \
                or fields[-1] != mapping['rfc']:
            valid = False; continue
        weak += int(mapping['weak'])
    output.append(observed('tls_ciphers', {'weakCipherCount': weak}) if valid else unavailable('tls_ciphers', not enumeration_ran))
    return output
