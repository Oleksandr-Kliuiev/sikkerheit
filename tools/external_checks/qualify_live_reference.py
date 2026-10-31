"""Independent bounded dig/curl observation of two explicit public DNS/MTA-STS references; no scanner library."""
import argparse
import ast
import datetime
import ipaddress
import json
from pathlib import Path
import re
import subprocess

DOMAINS = ('vardahei.tech', 'gmail.com')


def txt_records(answer):
    records = []
    for line in answer.splitlines():
        if line.startswith(';'): continue
        fields = line.split(None, 4)
        if len(fields) != 5 or fields[3] != 'TXT': continue
        quoted = re.findall(r'"(?:\\.|[^"\\])*"', fields[4])
        if not quoted: raise ValueError('invalid_independent_txt')
        records.append(''.join(ast.literal_eval(part) for part in quoted))
    return records


def tags(record):
    result = {}
    for item in record.split(';'):
        key, equal, value = item.strip().partition('=')
        if equal:
            key = key.lower()
            if key in result: raise ValueError('duplicate_reference_tag')
            result[key] = value.strip()
    return result


def compare(report, observation):
    checks = {row['checkId']: row for row in report['checks']}
    assertions = []
    for name in ('spf', 'dmarc', 'tls_reporting'):
        row = checks[name]; expected = observation[name]
        if row['status'] != 'observed' or row['facts']['recordPresent'] != expected['present']:
            raise ValueError('live_reference_presence_mismatch_' + name)
        assertions.append(name + '.recordPresent')
    if observation['dmarc']['present']:
        for field, tag in [('policy', 'p'), ('subdomainPolicy', 'sp')]:
            if checks['dmarc']['facts'][field] != observation['dmarc']['tags'].get(tag):
                raise ValueError('live_reference_dmarc_mismatch')
            assertions.append('dmarc.' + field)
    mta = checks['mta_sts']; expected = observation['mta_sts']
    if mta['status'] != 'observed' or mta['facts']['policyPresent'] != expected['policyPresent']:
        raise ValueError('live_reference_policy_presence_mismatch')
    assertions.append('mta_sts.policyPresent')
    if expected['policyPresent']:
        if mta['facts']['mode'] != expected['mode']: raise ValueError('live_reference_policy_mode_mismatch')
        assertions.append('mta_sts.mode')
    if checks['dnssec']['status'] != 'unsupported': raise ValueError('dnssec_was_claimed_verified')
    assertions.append('dnssec.unsupported')
    return assertions


def collect(domain, output):
    if domain not in DOMAINS: raise ValueError('explicit_public_reference_required')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    counter = 0
    def query(name, kind):
        nonlocal counter
        if not re.fullmatch(r'[a-z0-9_][a-z0-9_.-]{0,251}[a-z0-9]', name): raise ValueError('invalid_reference_dns_name')
        for resolver in ('9.9.9.9', '1.1.1.1'):
            result = subprocess.run(['dig', '@' + resolver, '+time=3', '+tries=1', '+noall', '+answer', '+comments', name, kind],
                                    capture_output=True, timeout=5, check=False)
            text = result.stdout.decode('utf-8', errors='strict')
            counter += 1
            (output / f'dns-{counter:02d}.txt').write_text(text)
            (output / f'dns-{counter:02d}-query.json').write_text(json.dumps(
                {'name': name, 'type': kind, 'resolver': resolver, 'exitCode': result.returncode}, indent=2) + '\n')
            if result.returncode == 0 and re.search(r'status: (NOERROR|NXDOMAIN)', text): return text
        raise ValueError('independent_dns_unavailable')
    raw = {name: txt_records(query(prefix + domain, 'TXT')) for name, prefix in
           [('spf', ''), ('dmarc', '_dmarc.'), ('tls_reporting', '_smtp._tls.'), ('mta_sts', '_mta-sts.')]}
    selected = {name: [record for record in raw[name] if record.lower().startswith(prefix)] for name, prefix in
                [('spf', 'v=spf1'), ('dmarc', 'v=dmarc1'), ('tls_reporting', 'v=tlsrptv1'), ('mta_sts', 'v=stsv1')]}
    observation = {name: {'present': bool(selected[name])} for name in ('spf', 'dmarc', 'tls_reporting')}
    if len(selected['dmarc']) > 1: raise ValueError('ambiguous_reference_dmarc')
    observation['dmarc']['tags'] = tags(selected['dmarc'][0]) if selected['dmarc'] else {}
    observation['mta_sts'] = {'policyPresent': False, 'mode': None}
    if selected['mta_sts']:
        host = 'mta-sts.' + domain
        addresses = []
        for kind in ('A', 'AAAA'):
            for line in query(host, kind).splitlines():
                fields = line.split()
                if len(fields) == 5 and fields[3] == kind: addresses.append(ipaddress.ip_address(fields[4]))
        if not addresses or any(not address.is_global for address in addresses): raise ValueError('nonpublic_reference_https_address')
        address = str(addresses[0]); address = '[' + address + ']' if ':' in address else address
        result = subprocess.run(['curl', '--silent', '--show-error', '--fail-with-body', '--http1.1', '--proto', '=https',
            '--tlsv1.2', '--noproxy', '*', '--max-redirs', '0', '--max-time', '10', '--max-filesize', '65536',
            '--resolve', host + ':443:' + address, '--dump-header', str(output / 'https-headers.txt'),
            '--output', str(output / 'policy.txt'), 'https://' + host + '/.well-known/mta-sts.txt'], capture_output=True, timeout=12)
        if result.returncode != 0: raise ValueError('independent_reference_https_failed')
        policy = (output / 'policy.txt').read_text(encoding='utf-8', errors='strict')
        if len(policy.encode()) > 65536: raise ValueError('reference_policy_limit')
        parsed = {}
        for line in policy.splitlines():
            key, equal, value = line.partition(':')
            if equal and key.strip() in ('version', 'mode', 'max_age'):
                if key.strip() in parsed: raise ValueError('duplicate_policy_field')
                parsed[key.strip()] = value.strip()
        if parsed.get('version') != 'STSv1' or parsed.get('mode') not in ('none', 'testing', 'enforce'):
            raise ValueError('invalid_independent_policy')
        observation['mta_sts'] = {'policyPresent': True, 'mode': parsed['mode']}
    value = {'domain': domain, 'observedAt': datetime.datetime.now(datetime.timezone.utc).isoformat(),
             'method': 'independent dig (Quad9 then Cloudflare fallback) and pinned public curl TLS',
             'observations': observation, 'dnsRequests': counter}
    (output / 'observations.json').write_text(json.dumps(value, indent=2) + '\n')
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--domain', choices=DOMAINS, required=True); parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    value = collect(args.domain, args.output)
    if args.report:
        assertions = compare(json.loads(args.report.read_text()), value['observations'])
        (args.output / 'comparison.json').write_text(json.dumps({'passed': True, 'assertions': assertions,
            'notIndependentlyCompared': ['SPF lookup/authorization expansion', 'DMARC legacy percentage', 'full policy MX matching', 'DNSSEC']}, indent=2) + '\n')
    print(json.dumps({'domain': args.domain, 'collected': True, 'compared': args.report is not None}))


if __name__ == '__main__':
    main()
