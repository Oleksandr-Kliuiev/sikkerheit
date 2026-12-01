"""Qualify explicit domain records from a private Exchange draft. Offline plan unless --fetch is supplied."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
from urllib.parse import urlencode
import uuid

DOMAIN = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$')


class DnsFailure(Exception):
    pass


def domain(value):
    if not isinstance(value, str) or len(value) > 253 or not DOMAIN.fullmatch(value):
        raise DnsFailure('invalid_domain')
    return value


class Resolver:
    def __init__(self):
        self.cache = {}
        self.requests = 0

    def query(self, name, kind):
        if (name, kind) in self.cache:
            return self.cache[name, kind]
        if not re.fullmatch(r'[a-z0-9_.-]{1,253}', name) or kind not in ('TXT', 'CNAME') or self.requests >= 500:
            raise DnsFailure('query_limit_or_invalid_name')
        self.requests += 1
        connection = http.client.HTTPSConnection('cloudflare-dns.com', context=ssl.create_default_context(), timeout=20)
        try:
            connection.request('GET', '/dns-query?' + urlencode({'name': name, 'type': kind}),
                               headers={'Accept': 'application/dns-json', 'User-Agent': 'Sikkerheit-assurance/0.3.3'})
            response = connection.getresponse()
            if response.status != 200:
                raise DnsFailure('dns_http_failure')
            body = response.read(262145)
            if len(body) > 262144:
                raise DnsFailure('dns_response_limit')
            data = json.loads(body)
            if type(data.get('Status')) is not int or data['Status'] not in (0, 3):
                raise DnsFailure('dns_failure')
            answers = data.get('Answer', [])
            if not isinstance(answers, list) or len(answers) > 100:
                raise DnsFailure('dns_answer_limit')
            values = []
            expected_type = 16 if kind == 'TXT' else 5
            for row in answers:
                if row.get('type') != expected_type or row.get('name', '').lower().rstrip('.') != name:
                    continue
                text = row.get('data')
                if not isinstance(text, str) or len(text) > 16384:
                    raise DnsFailure('invalid_dns_text')
                if kind == 'TXT':
                    chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', text)
                    if not chunks or re.sub(r'"(?:[^"\\]|\\.)*"', '', text).strip() or '\\' in ''.join(chunks):
                        raise DnsFailure('unsupported_txt_encoding')
                    text = ''.join(chunks)
                values.append(text)
            self.cache[name, kind] = values
            return values
        finally:
            connection.close()


def spf(name, query, seen=None, budget=None):
    seen = set() if seen is None else seen
    budget = [0] if budget is None else budget
    if name in seen or budget[0] > 10:
        return 'fail'
    records = [v for v in query(name, 'TXT') if v.lower().startswith('v=spf1')]
    if len(records) != 1:
        return 'fail'
    terms = records[0].split()
    if not terms or terms[0].lower() != 'v=spf1':
        return 'unknown'
    seen = seen | {name}
    result = 'pass'
    terminal = False
    for index, term in enumerate(terms[1:]):
        if term in ('-all', '~all', '?all', '+all', 'all'):
            if index != len(terms) - 2 or term in ('+all', 'all') or len(seen) == 1 and term != '-all':
                return 'fail'
            terminal = True
        elif term.startswith(('ip4:', 'ip6:')):
            try:
                network = ipaddress.ip_network(term[4:], strict=False)
                if network.version != (4 if term.startswith('ip4:') else 6):
                    return 'fail'
            except ValueError:
                return 'fail'
        elif term.startswith('include:'):
            budget[0] += 1
            if budget[0] > 10:
                return 'fail'
            child = domain(term[8:].lower())
            status = spf(child, query, seen, budget)
            if status != 'pass':
                result = status
        else:
            # a/mx/exists/ptr/macros/redirect need a fuller SPF evaluator; never infer success.
            result = 'unknown'
    return result if terminal else 'unknown'


def dmarc(name, query):
    records = [v for v in query('_dmarc.' + name, 'TXT') if v.lower().startswith('v=dmarc1')]
    if len(records) != 1:
        return 'fail'
    fields = {}
    for part in records[0].split(';'):
        if not part.strip():
            continue
        key, separator, value = part.strip().partition('=')
        if not separator or key in fields:
            return 'unknown'
        fields[key] = value
    if fields.get('v') != 'DMARC1':
        return 'unknown'
    return 'pass' if fields.get('p') in ('quarantine', 'reject') and fields.get('pct', '100') == '100' else 'fail'


def dkim(row, query):
    if row.get('dkimEnabled') is False:
        return 'fail'
    if row.get('dkimEnabled') is not True or not isinstance(row.get('selectors'), list) or len(row['selectors']) != 2:
        return 'unknown'
    for index, target in enumerate(row['selectors'], 1):
        domain(target)
        cname = query(f'selector{index}._domainkey.' + domain(row['name']), 'CNAME')
        if [v.lower().rstrip('.') for v in cname] != [target]:
            return 'fail'
        records = query(target, 'TXT')
        if len(records) != 1:
            return 'unknown'
        pairs = [v.strip().partition('=') for v in records[0].split(';') if v.strip()]
        if any(not separator for _, separator, _ in pairs) or len({k for k, _, _ in pairs}) != len(pairs):
            return 'unknown'
        tags = {k: v for k, _, v in pairs}
        try:
            if tags.get('v', 'DKIM1') != 'DKIM1' or tags.get('k', 'rsa') != 'rsa':
                return 'unknown'
            key = rsa_key(base64.b64decode(tags.get('p', ''), validate=True))
            if key is None:
                return 'unknown'
            if not key:
                return 'fail'
        except ValueError:
            return 'unknown'
    return 'pass'


def rsa_key(data):
    """Bounded DER SubjectPublicKeyInfo parser: RSA algorithm, positive modulus >=2048 bits, sane exponent."""
    def item(blob, tag):
        if len(blob) < 2 or blob[0] != tag:
            raise ValueError('der_tag')
        length, offset = blob[1], 2
        if length & 128:
            count = length & 127
            if not 1 <= count <= 3 or len(blob) < 2 + count:
                raise ValueError('der_length')
            length, offset = int.from_bytes(blob[2:2+count]), 2 + count
        if offset + length > len(blob):
            raise ValueError('der_truncated')
        return blob[offset:offset+length], blob[offset+length:]
    if len(data) > 4096:
        return None
    try:
        root, tail = item(data, 48)
        algorithm, body = item(root, 48)
        if tail or algorithm != bytes.fromhex('06092a864886f70d0101010500'):
            return None
        bits, tail = item(body, 3)
        if tail or not bits or bits[0] != 0:
            return None
        key, tail = item(bits[1:], 48)
        modulus, rest = item(key, 2)
        exponent, rest = item(rest, 2)
        return not tail and not rest and bool(modulus) and modulus[0] < 128 and bool(exponent) and exponent[0] < 128 \
            and int.from_bytes(modulus).bit_length() >= 2048 and 3 <= int.from_bytes(exponent) <= 2**32 - 1 and int.from_bytes(exponent) % 2 == 1
    except ValueError:
        return None


def build(draft, query):
    if draft.get('schemaVersion') != 'exchange-mail-readonly-v1' or not isinstance(draft.get('domains'), list) or len(draft['domains']) > 100:
        raise DnsFailure('invalid_exchange_draft')
    organization = str(uuid.UUID(draft['organizationId']))
    tenant = str(uuid.UUID(draft['tenantId']))
    rows = []
    for row in draft['domains']:
        name = domain(row['name'])
        statuses = {}
        for field, check in [('spf', lambda: spf(name, query)), ('dkim', lambda: dkim(row, query)), ('dmarc', lambda: dmarc(name, query))]:
            try:
                statuses[field] = check()
            except (DnsFailure, ValueError, TypeError, KeyError, OSError, http.client.HTTPException):
                statuses[field] = 'unknown'
        rows.append({'name': name} | statuses)
    mail = {k: draft[k] for k in ('observedAt', 'complete', 'smtpAuthDisabled', 'mailboxes')}
    mail.update({'tenantId': tenant, 'domains': rows})
    canonical = json.dumps(mail, sort_keys=True, separators=(',', ':'))
    return {'schemaVersion': 'assurance-v1', 'organizationId': organization,
            'revision': hashlib.sha256(canonical.encode()).hexdigest(),
            'collectedAt': datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z'),
            'backup': None, 'mail': mail}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--fetch', action='store_true')
    args = parser.parse_args()
    if args.input.is_symlink() or args.input.stat().st_size > 8 * 1024 * 1024:
        raise DnsFailure('unsafe_input')
    draft = json.loads(args.input.read_text(encoding='utf-8'))
    names = [domain(r['name']) for r in draft['domains']]
    if not args.fetch:
        print(json.dumps({'mode': 'offline_plan', 'domains': len(names), 'resolver': 'cloudflare-dns.com', 'methods': ['GET']}))
        return
    if args.output is None or args.output.exists():
        raise DnsFailure('new_output_path_required')
    result = build(draft, Resolver().query)
    descriptor = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(descriptor, 'w') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'mode': 'draft_saved', 'domains': len(names)}))


if __name__ == '__main__':
    try:
        main()
    except (DnsFailure, OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit('mail_dns_failed: ' + type(error).__name__)
