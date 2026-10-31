"""Minimized worker protocol. No tenant identity, credentials, raw scanner output or arbitrary URLs."""
import json
import re

MAX_BYTES = 1048576
CHECKS = ('spf', 'dmarc', 'dnssec', 'mta_sts', 'tls_reporting')
TYPES = ('A', 'AAAA', 'MX', 'NS', 'SOA', 'TXT', 'SPF', 'CNAME')
LABEL = re.compile(r'^[a-z0-9_*-]{1,63}$')


class InvalidInput(Exception):
    pass


def closed(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise InvalidInput()


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidInput()
        result[key] = value
    return result


def reject_constant(_):
    raise InvalidInput()


def depth(value, level=0):
    if level > 12:
        raise InvalidInput()
    if isinstance(value, dict):
        for child in value.values():
            depth(child, level + 1)
    elif isinstance(value, list):
        for child in value:
            depth(child, level + 1)


def name(value, target=False):
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or value != value.lower():
        raise InvalidInput()
    labels = value.split('.')
    if any(not LABEL.fullmatch(label) or label.startswith('-') or label.endswith('-') for label in labels):
        raise InvalidInput()
    if any('*' in label and (label != '*' or index != 0) for index, label in enumerate(labels)):
        raise InvalidInput()
    if target and (len(labels) < 2 or any('_' in label or '*' in label for label in labels)
                   or not re.fullmatch(r'[a-z][a-z0-9-]*', labels[-1])):
        raise InvalidInput()
    return value


def read(stream):
    data = stream.read(MAX_BYTES + 1)
    if not 0 < len(data) <= MAX_BYTES:
        raise InvalidInput()
    value = json.loads(data, object_pairs_hook=unique_keys, parse_constant=reject_constant)
    depth(value)
    closed(value, ('schemaVersion', 'domain', 'checks', 'dns', 'mtaStsPolicy'))
    if value['schemaVersion'] != 'sikkerheit-checkdmarc-input-v1':
        raise InvalidInput()
    name(value['domain'], target=True)
    checks = value['checks']
    if not isinstance(checks, list) or not 1 <= len(checks) <= len(CHECKS) or any(c not in CHECKS for c in checks):
        raise InvalidInput()
    if len(set(checks)) != len(checks):
        raise InvalidInput()
    dns = value['dns']
    if not isinstance(dns, list) or len(dns) > 256:
        raise InvalidInput()
    seen = set()
    for row in dns:
        closed(row, ('name', 'type', 'state', 'wire'))
        name(row['name'])
        if row['type'] not in TYPES or row['state'] not in ('answer', 'timeout', 'network_error'):
            raise InvalidInput()
        key = (row['name'], row['type'])
        if key in seen:
            raise InvalidInput()
        seen.add(key)
        if row['state'] == 'answer':
            if not isinstance(row['wire'], str) or not 1 <= len(row['wire']) <= 87384:
                raise InvalidInput()
        elif row['wire'] is not None:
            raise InvalidInput()
    policy = value['mtaStsPolicy']
    if policy is not None:
        closed(policy, ('state', 'text'))
        if policy['state'] not in ('available', 'not_found', 'timeout', 'network_error'):
            raise InvalidInput()
        if policy['state'] == 'available':
            if not isinstance(policy['text'], str) or len(policy['text'].encode('utf-8')) > 65536:
                raise InvalidInput()
        elif policy['text'] is not None:
            raise InvalidInput()
    return value
