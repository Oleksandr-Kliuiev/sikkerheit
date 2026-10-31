"""Bounded SPF pass-set analysis of a *valid*, pinned checkdmarc AST (RFC 7208).

Only prefix lengths cross the boundary. Unknown sender-dependent mechanisms produce lower/upper
sets, never an invented empty authorization. Includes match their child's pass set; redirects
apply only to the remaining addresses. Qualifiers and first-match ordering are preserved.
"""
import ipaddress
import re

import dns.resolver

MAX_TERMS = 2048
MAX_RANGES = 4096
MAX_DEPTH = 32


class AnalysisLimit(Exception):
    pass


def union(rows):
    result = []
    for first, last in sorted(rows):
        if result and first <= result[-1][1] + 1:
            result[-1] = result[-1][0], max(last, result[-1][1])
        else:
            result.append((first, last))
        if len(result) > MAX_RANGES:
            raise AnalysisLimit()
    return result


def intersect(left, right):
    result, i, j = [], 0, 0
    while i < len(left) and j < len(right):
        start, end = max(left[i][0], right[j][0]), min(left[i][1], right[j][1])
        if start <= end:
            result.append((start, end))
        if left[i][1] < right[j][1]:
            i += 1
        else:
            j += 1
    return result


def subtract(left, right):
    result, j = [], 0
    for start, end in left:
        while j < len(right) and right[j][1] < start:
            j += 1
        k = j
        while k < len(right) and right[k][0] <= end:
            if start < right[k][0]:
                result.append((start, right[k][0] - 1))
            start = max(start, right[k][1] + 1)
            if start > end:
                break
            k += 1
        if start <= end:
            result.append((start, end))
        if len(result) > MAX_RANGES:
            raise AnalysisLimit()
    return result


def minimum_prefix(rows, bits):
    minimum = None
    for start, end in rows:
        while start <= end:
            aligned = (start & -start).bit_length() - 1 if start else bits
            size = min(aligned, (end - start + 1).bit_length() - 1)
            minimum = min(minimum, bits - size) if minimum is not None else bits - size
            start += 1 << size
    return minimum


def mechanism_terms(record):
    result = []
    for term in record.split()[1:]:
        bare = term.lstrip('+-~?')
        if bare.lower() == 'all':
            break
        match = re.match(r'([a-zA-Z][a-zA-Z0-9_.-]*)([:/=]|$)', bare)
        if match is None:
            raise AnalysisLimit()
        if match[2] != '=':
            result.append((match[1].lower(), bare))
    return result


class Analyzer:
    def __init__(self, resolver):
        self.resolver = resolver
        self.remaining_terms = MAX_TERMS
        self.address_cache = {}

    def addresses(self, host, kinds=('A', 'AAAA')):
        key = host, kinds
        if key not in self.address_cache:
            rows = []
            for kind in kinds:
                try:
                    rows.extend(str(row) for row in self.resolver.resolve(host, kind))
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                    pass
            self.address_cache[key] = rows
        return self.address_cache[key]

    @staticmethod
    def networks(values, bits, prefix=None):
        rows = []
        for value in values:
            network = ipaddress.ip_network(value, strict=False)
            if network.max_prefixlen == bits:
                if prefix is not None:
                    network = ipaddress.ip_network((network.network_address, prefix), strict=False)
                rows.append((int(network.network_address), int(network.broadcast_address)))
        return union(rows)

    def match(self, mechanism, term, bits, depth):
        universe = [(0, (1 << bits) - 1)]
        kind, value = mechanism['mechanism'], mechanism['value']
        if '%' in value:
            return [], universe, universe
        if kind in ('ip4', 'ip6'):
            rows = self.networks([value], bits)
        elif kind == 'include':
            return self.evaluate(mechanism.get('parsed'), mechanism.get('record'), bits, depth + 1)
        elif kind == 'a':
            if 'addresses' not in mechanism and mechanism.get('void_dns_lookups') != 1:
                return [], universe, universe
            rows = self.networks(mechanism.get('addresses', []), bits)
        elif kind == 'mx':
            # 6.0.4 normalizes AST value to the hostname and loses the dual CIDR. Recover only
            # this validated term's suffix, not a second SPF grammar/parser.
            cidr = re.fullmatch(r'mx(?::[^/]+)?(?:/([0-9]+))?(?://([0-9]+))?', term, re.IGNORECASE)
            if cidr is None or 'hosts' not in mechanism and mechanism.get('void_dns_lookups') != 1:
                return [], universe, universe
            prefix = cidr[1 if bits == 32 else 2]
            rows = self.networks([address for host in mechanism.get('hosts', [])
                                  for address in self.addresses(host['hostname'])], bits,
                                 int(prefix) if prefix is not None else None)
        elif kind == 'exists':
            rows = universe if self.addresses(value, ('A',)) else []
        else:  # ptr depends on the SMTP client's reverse/forward-confirmed DNS, not target A.
            return [], universe, universe
        return rows, rows, []

    def evaluate(self, parsed, record, bits, depth=0):
        universe = [(0, (1 << bits) - 1)]
        if parsed is None or record is None:
            return [], universe, universe
        if depth > MAX_DEPTH:
            raise AnalysisLimit()
        mechanisms = parsed['mechanisms']
        terms = mechanism_terms(record)
        if len(terms) != len(mechanisms):  # A warning may have omitted an unresolved AST node.
            return [], universe, universe
        remaining_low, remaining_high = universe, universe
        passed_low, passed_high = [], []
        errors = []
        for mechanism, (kind, term) in zip(mechanisms, terms):
            self.remaining_terms -= 1
            if self.remaining_terms < 0:
                raise AnalysisLimit()
            if kind != mechanism['mechanism']:
                return [], universe, universe
            low, high, possible_error = self.match(mechanism, term, bits, depth)
            errors = union(errors + intersect(remaining_high, possible_error))
            if mechanism['action'] == 'pass':
                passed_low = union(passed_low + intersect(remaining_low, low))
                passed_high = union(passed_high + intersect(remaining_high, high))
            remaining_low = subtract(remaining_low, union(high + possible_error))
            remaining_high = subtract(remaining_high, low)
        redirect = parsed.get('redirect')
        if redirect is not None:
            low, high, possible_error = self.evaluate(redirect.get('parsed'), redirect.get('record'), bits, depth + 1)
            errors = union(errors + intersect(remaining_high, possible_error))
        else:
            low = high = universe if parsed['all'] == 'pass' else []
        return union(passed_low + intersect(remaining_low, low)), union(passed_high + intersect(remaining_high, high)), errors


def authorization(result, resolver):
    if result.get('valid') is not True:
        return None
    try:
        analyzer = Analyzer(resolver)
        ipv4 = analyzer.evaluate(result.get('parsed'), result.get('record'), 32)
        ipv6 = analyzer.evaluate(result.get('parsed'), result.get('record'), 128)
        return {'complete': ipv4[0] == ipv4[1] and ipv6[0] == ipv6[1] and not ipv4[2] and not ipv6[2],
                'ipv4PassPrefixMinimum': minimum_prefix(ipv4[0], 32),
                'ipv6PassPrefixMinimum': minimum_prefix(ipv6[0], 128)}
    except (AnalysisLimit, ValueError, KeyError, TypeError):
        return {'complete': False, 'ipv4PassPrefixMinimum': None, 'ipv6PassPrefixMinimum': None}
