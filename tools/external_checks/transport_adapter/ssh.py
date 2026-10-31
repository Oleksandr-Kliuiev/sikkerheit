"""ssh-audit 3.9.0 JSON minimization, not a network runner or an authorization boundary."""
import ipaddress
import re

from transport_adapter.protocol import InvalidTransportOutput, read

VERSION = '3.9.0'
CATEGORIES = ('kex', 'key', 'enc', 'mac')
ALGORITHM = re.compile(r'[A-Za-z0-9@_.+/*=-]{1,256}\Z')


def endpoint(address, port):
    try:
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError()
        value = ipaddress.ip_address(address)
        if str(value) != address or '%' in address:
            raise ValueError()
        return value
    except (TypeError, ValueError):
        raise InvalidTransportOutput() from None


def arguments(address, port):
    """Fixed argv suffix for a pinned numeric IP. Caller must enforce scope/egress and process limits."""
    endpoint(address, port)
    return ['--json', '--no-colors', '--skip-rate-test', '--timeout', '3', '--port', str(port), address]


def normalize(raw, address, port, exit_code):
    """Warnings/failures (exit2/3) are observations; connection/tool failures are never clean results."""
    endpoint(address, port)
    if type(exit_code) is not int or exit_code not in (0, 2, 3):
        raise InvalidTransportOutput()
    value = read(raw)
    required = {'banner', 'target', *CATEGORIES}
    allowed = required | {'compression', 'fingerprints', 'cves', 'recommendations', 'additional_notes'}
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - allowed:
        raise InvalidTransportOutput()
    if value['target'] != address + ':' + str(port):
        raise InvalidTransportOutput()
    banner = value['banner']
    if not isinstance(banner, dict) or banner.get('protocol') != '2.0':
        raise InvalidTransportOutput()
    weak = set()
    key_sizes = []
    missing_key_size = False
    uncertain_classification = False
    total = 0
    for category in CATEGORIES:
        rows = value[category]
        if not isinstance(rows, list) or not 1 <= len(rows) <= 256:
            raise InvalidTransportOutput()
        seen = set()
        for row in rows:
            if not isinstance(row, dict) or not {'algorithm', 'notes'} <= row.keys() \
                    or row.keys() - {'algorithm', 'notes', 'keysize', 'ca_algorithm', 'casize'}:
                raise InvalidTransportOutput()
            name = row['algorithm']
            if not isinstance(name, str) or not ALGORITHM.fullmatch(name) or name in seen:
                raise InvalidTransportOutput()
            seen.add(name)
            notes = row['notes']
            if not isinstance(notes, dict) or notes.keys() - {'fail', 'warn', 'info'}:
                raise InvalidTransportOutput()
            for level, messages in notes.items():
                if not isinstance(messages, list) or not all(isinstance(s, str) and 0 < len(s) <= 4096 for s in messages):
                    raise InvalidTransportOutput()
                if 'using unknown algorithm' in messages:
                    uncertain_classification = True
                if level in ('fail', 'warn') and messages:
                    weak.add((category, name))
            if category == 'key':
                size = row.get('keysize')
                if size is None:
                    # Upstream omits Ed25519/ECDSA sizes. Do not invent RSA-equivalent bit counts.
                    missing_key_size = True
                elif type(size) is not int or not 1 <= size <= 32768:
                    raise InvalidTransportOutput()
                else:
                    key_sizes.append(size)
            total += 1
    if total > 1000:
        raise InvalidTransportOutput()
    facts = {'weakAlgorithmCount': None if uncertain_classification else len(weak),
             'hostKeyMinimumBits': min(key_sizes) if key_sizes and not missing_key_size else None}
    return {'checkId': 'ssh_algorithms', 'status': 'observed', 'reasonCode': None, 'facts': facts}
