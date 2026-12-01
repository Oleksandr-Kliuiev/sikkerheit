"""Use the pinned public APIs; minimize results before they cross the worker boundary."""
import dns.exception
import dns.resolver
from checkdmarc.dmarc import check_dmarc
from checkdmarc.spf import check_spf
from checkdmarc.utils import DNS_CACHE
from checkdmarc.smtp_tls_reporting import check_smtp_tls_reporting
from checkdmarc.mta_sts import (MTASTSError, MTASTSRecordNotFound, parse_mta_sts_policy, parse_mta_sts_record,
                                query_mta_sts_record, mx_in_mta_sts_patterns)
from snapshot import DmarcDiscoveryResolver
from spf_authorization import authorization
from dmarc_legacy import percentage


def entry(check, facts=None, reason=None):
    return {'checkId': check, 'status': 'observed' if reason is None else 'unsupported' if reason == 'unsupported' else 'error',
            'reasonCode': reason, 'facts': facts if reason is None else None}


def value(tags, key):
    row = tags.get(key)
    return row.get('value') if isinstance(row, dict) else None


def policy(value):
    return value if value in ('none', 'quarantine', 'reject') else None


def spf(domain, resolver):
    result = check_spf(domain, resolver=resolver, retries=0)
    count = result.get('dns_lookups')
    action = result.get('parsed', {}).get('all')
    return {'recordPresent': resolver.has_record(domain, 'v=spf1'), 'valid': result['valid'],
            'lookupCount': count if type(count) is int and 0 <= count <= 100 else None,
            'allAction': action if action in ('pass', 'fail', 'softfail', 'neutral') else None,
            'authorization': authorization(result, resolver)}


def dmarc(domain, resolver):
    result = check_dmarc(domain, resolver=DmarcDiscoveryResolver(domain, resolver), retries=0)
    tags = result.get('tags', {})
    requested = policy(value(tags, 'p'))
    subdomain = policy(value(tags, 'sp'))
    location = result.get('location')
    if isinstance(location, str) and location.lower() != domain:
        try:
            resolver.resolve(domain, 'TXT')  # Establish existence before choosing RFC 9989 np versus sp.
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            pass
        requested = policy(value(tags, 'np')) if resolver.nxdomain(domain) else subdomain or requested
    if value(tags, 't') == 'y':
        requested = 'none'  # Test mode does not request application of the published enforcement policy.
    labels = domain.split('.')
    present = any(resolver.has_record('_dmarc.' + '.'.join(labels[i:]), 'v=DMARC1') for i in range(len(labels)))
    return {'recordPresent': present, 'valid': result['valid'], 'policy': requested, 'subdomainPolicy': subdomain,
            'legacyPercentage': percentage(result)}


def tls_reporting(domain, resolver):
    result = check_smtp_tls_reporting(domain, resolver=resolver, retries=0)
    return {'recordPresent': resolver.has_record('_smtp._tls.' + domain, 'v=TLSRPTv1'), 'valid': result['valid']}


def mta_sts(domain, resolver, supplied):
    try:
        record = query_mta_sts_record(domain, resolver=resolver, retries=0)
        parse_mta_sts_record(record['record'])
    except MTASTSRecordNotFound:
        return {'policyPresent': False, 'valid': False, 'mode': None}, False, None
    except MTASTSError:
        return {'policyPresent': None, 'valid': False, 'mode': None}, False, None
    if supplied is None:
        return None, True, None
    if supplied['state'] in ('timeout', 'network_error'):
        return None, False, supplied['state']
    if supplied['state'] == 'not_found':
        return {'policyPresent': False, 'valid': False, 'mode': None}, False, None
    try:
        parsed = parse_mta_sts_policy(supplied['text'])['policy']
    except MTASTSError:
        return {'policyPresent': True, 'valid': False, 'mode': None}, False, None
    valid = True
    if parsed['mode'] != 'none':
        try:
            mx = resolver.resolve(domain, 'MX')
            names = [str(row.exchange).rstrip('.').lower() for row in mx]
            valid = all(mx_in_mta_sts_patterns(host, parsed['mx']) for host in names) if names and all(names) else None
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            valid = None
    return {'policyPresent': True, 'valid': valid, 'mode': parsed['mode']}, False, None


def run(request, resolver):
    DNS_CACHE.clear()  # One snapshot context; never reuse another run's positive DNS cache.
    rows = []
    needs_policy = False
    for check in request['checks']:
        resolver.reset_failures()
        if check == 'dnssec':
            rows.append(entry(check, reason='unsupported'))
            continue
        try:
            reason = None
            if check == 'mta_sts':
                facts, needed, reason = mta_sts(request['domain'], resolver, request['mtaStsPolicy'])
                needs_policy = needs_policy or needed
            else:
                facts = {'spf': spf, 'dmarc': dmarc, 'tls_reporting': tls_reporting}[check](request['domain'], resolver)
        except (dns.exception.DNSException, ValueError, KeyError, TypeError):
            facts, reason = None, 'tool_error'
        if resolver.failures:
            reason = next(code for code in ('tool_error', 'timeout', 'network_error') if code in resolver.failures)
        rows.append(entry(check, facts, reason))
    missing = [{'name': host, 'type': kind} for host, kind in sorted(resolver.missing)]
    pending = bool(missing or needs_policy)
    return {'schemaVersion': 'sikkerheit-checkdmarc-output-v1', 'state': 'needs_input' if pending else 'result',
            'queries': missing, 'needsPolicy': needs_policy, 'checks': [] if pending else rows}
