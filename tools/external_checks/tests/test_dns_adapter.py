"""Real checkdmarc + dnspython, hermetic DNS wire corpus, no live DNS or sockets."""
import base64
import hashlib
import importlib.metadata
import io
import json
from pathlib import Path
import socket
import resource
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path('/opt/sikkerheit-dns') if Path('/opt/sikkerheit-dns').is_dir()
                       else Path(__file__).resolve().parents[1] / 'dns_adapter'))
import dns.flags
import dns.message
import dns.rcode
import dns.rrset
from checks import run
from protocol import read, InvalidInput
from snapshot import SnapshotResolver

DOMAIN = 'example.test'


def request(checks=None, domain=DOMAIN):
    return {'schemaVersion': 'sikkerheit-checkdmarc-input-v1', 'domain': domain,
            'checks': checks or ['spf', 'dmarc', 'dnssec', 'mta_sts', 'tls_reporting'], 'dns': [], 'mtaStsPolicy': None}


def wire(host, kind, records=(), rcode=dns.rcode.NOERROR, cname=None):
    message = dns.message.make_response(dns.message.make_query(host, kind))
    message.set_rcode(rcode)
    target = cname or host
    if cname:
        message.answer.append(dns.rrset.from_text(host + '.', 60, 'IN', 'CNAME', cname + '.'))
    if records:
        message.answer.append(dns.rrset.from_text(target + '.', 60, 'IN', kind, *records))
    return {'name': host, 'type': kind, 'state': 'answer', 'wire': base64.b64encode(message.to_wire()).decode()}


def solve(value, records=None, errors=None, policy=None):
    records, errors = records or {}, errors or {}
    value = json.loads(json.dumps(value))
    for _ in range(32):
        checked = read(io.BytesIO(json.dumps(value).encode()))
        with patch.object(socket.socket, 'connect', side_effect=AssertionError('unexpected_network')):
            result = run(checked, SnapshotResolver(checked['dns']))
        if result['state'] == 'result':
            return {row['checkId']: row for row in result['checks']}
        for query in result['queries']:
            key = query['name'], query['type']
            if key in errors:
                state = errors[key]
                row = wire(*key, rcode=dns.rcode.SERVFAIL) if state == 'servfail' else {**query, 'state': state, 'wire': None}
            else:
                answer = records.get(key, ())
                row = answer if isinstance(answer, dict) else wire(*key, answer)
            value['dns'].append(row)
        if result['needsPolicy']:
            value['mtaStsPolicy'] = policy or {'state': 'not_found', 'text': None}
    raise AssertionError('bounded adaptive lookup did not converge')


class AdapterTests(unittest.TestCase):
    def test_image_contains_exact_distribution_versions_worker_sources_and_all_license_notices(self):
        root = Path('/usr/share/doc/sikkerheit-external')
        manifest = json.loads((root / 'packages.json').read_text())
        self.assertEqual(27, len(manifest['packages']))
        for package in manifest['packages']:
            self.assertEqual(package['version'], importlib.metadata.version(package['name']))
            distribution = importlib.metadata.distribution(package['name'])
            for notice in package['licenseFiles']:
                self.assertEqual(notice['sha256'], hashlib.sha256(distribution.locate_file(notice['path']).read_bytes()).hexdigest())
            if 'supplementalNotice' in package:
                notice = package['supplementalNotice']
                self.assertEqual(notice['sha256'], hashlib.sha256((root / Path(notice['path']).name).read_bytes()).hexdigest())
        build = json.loads((root / 'build-inputs.json').read_text())
        for source, expected in build['sources'].items():
            if source.startswith('dns_adapter/'):
                self.assertEqual(expected, hashlib.sha256((Path('/opt/sikkerheit-dns') / Path(source).name).read_bytes()).hexdigest())

    def test_good_posture_is_minimized_and_unqualified_dnssec_is_explicit(self):
        rows = solve(request(), {
            (DOMAIN, 'TXT'): ['"v=spf1 -all"'], ('_dmarc.' + DOMAIN, 'TXT'): ['"v=DMARC1; p=reject"'],
            ('_smtp._tls.' + DOMAIN, 'TXT'): ['"v=TLSRPTv1; rua=mailto:reports@example.test"'],
            ('_mta-sts.' + DOMAIN, 'TXT'): ['"v=STSv1; id=1"'], (DOMAIN, 'MX'): ['10 mail.example.test.'],
        }, policy={'state': 'available', 'text': 'version: STSv1\nmode: enforce\nmax_age: 86400\nmx: *.example.test\n'})
        self.assertTrue(rows['spf']['facts']['valid'])
        self.assertEqual(0, rows['spf']['facts']['lookupCount'])
        self.assertEqual('fail', rows['spf']['facts']['allAction'])
        self.assertEqual('reject', rows['dmarc']['facts']['policy'])
        self.assertTrue(rows['tls_reporting']['facts']['valid'])
        self.assertEqual({'policyPresent': True, 'valid': True, 'mode': 'enforce'}, rows['mta_sts']['facts'])
        self.assertEqual(('unsupported', 'unsupported', None), (rows['dnssec']['status'], rows['dnssec']['reasonCode'], rows['dnssec']['facts']))
        self.assertNotIn('reports@', json.dumps(rows)); self.assertNotIn('v=spf1', json.dumps(rows))

    def test_missing_snapshots_never_return_fabricated_negative_facts(self):
        value = request(['spf'])
        result = run(value, SnapshotResolver([]))
        self.assertEqual('needs_input', result['state']); self.assertTrue(result['queries']); self.assertEqual([], result['checks'])

    def test_missing_records_and_invalid_syntax_are_observed_without_becoming_pass(self):
        missing = solve(request(['spf', 'dmarc']))
        self.assertEqual({'recordPresent': False, 'valid': False, 'lookupCount': None, 'allAction': None,
                          'authorization': None}, missing['spf']['facts'])
        self.assertFalse(missing['dmarc']['facts']['valid'])
        broken = solve(request(['spf']), {(DOMAIN, 'TXT'): ['"v=spf1 invalid-mechanism -all"']})
        self.assertTrue(broken['spf']['facts']['recordPresent']); self.assertFalse(broken['spf']['facts']['valid'])

    def test_timeout_and_servfail_are_errors_instead_of_observed_missing_records(self):
        for failure, expected in [('timeout', 'timeout'), ('servfail', 'network_error')]:
            with self.subTest(failure=failure):
                row = solve(request(['spf']), errors={(DOMAIN, 'TXT'): failure})['spf']
                self.assertEqual(('error', expected, None), (row['status'], row['reasonCode'], row['facts']))

    def test_multiple_spf_records_and_include_cycles_are_invalid(self):
        for records in [['"v=spf1 -all"', '"v=spf1 ~all"'], ['"v=spf1 include:example.test -all"']]:
            row = solve(request(['spf']), {(DOMAIN, 'TXT'): records})['spf']
            self.assertEqual('observed', row['status']); self.assertTrue(row['facts']['recordPresent']); self.assertFalse(row['facts']['valid'])

    def test_spf_lookup_limit_and_repeated_includes_use_real_library_counting(self):
        includes = ['inc' + str(i) + '.test' for i in range(11)]
        records = {(DOMAIN, 'TXT'): ['"v=spf1 ' + ' '.join('include:' + host for host in includes) + ' -all"']}
        records.update({(host, 'TXT'): ['"v=spf1 -all"'] for host in includes})
        row = solve(request(['spf']), records)['spf']
        self.assertFalse(row['facts']['valid']); self.assertEqual(11, row['facts']['lookupCount'])

    def test_valid_syntax_does_not_mean_a_strict_spf_policy_and_redirect_preserves_the_action(self):
        row = solve(request(['spf']), {(DOMAIN, 'TXT'): ['"v=spf1 +all"']})['spf']
        self.assertTrue(row['facts']['valid']); self.assertEqual('pass', row['facts']['allAction'])
        row = solve(request(['spf']), {(DOMAIN, 'TXT'): ['"v=spf1 redirect=redirect.test"'],
                    ('redirect.test', 'TXT'): ['"v=spf1 -all"']})['spf']
        self.assertTrue(row['facts']['valid']); self.assertEqual('fail', row['facts']['allAction'])

    def test_dmarc_inheritance_and_testing_mode_do_not_inherit_false_enforcement(self):
        domain = 'child.example.test'
        for record, expected in [('v=DMARC1; p=reject; sp=none', 'none'), ('v=DMARC1; p=reject; sp=quarantine', 'quarantine'),
                                 ('v=DMARC1; p=reject; t=y', 'none')]:
            with self.subTest(record=record):
                row = solve(request(['dmarc'], domain), {('_dmarc.' + DOMAIN, 'TXT'): ['"' + record + '"']})['dmarc']
                self.assertTrue(row['facts']['valid']); self.assertEqual(expected, row['facts']['policy'])

    def test_cname_responses_keep_presence_and_do_not_drop_the_alias_target_record(self):
        row = solve(request(['spf']), {(DOMAIN, 'TXT'): wire(DOMAIN, 'TXT', ['"v=spf1 -all"'], cname='alias.test')})['spf']
        self.assertEqual((True, True), (row['facts']['recordPresent'], row['facts']['valid']))

    def test_nonexistent_subdomain_uses_np_instead_of_the_existing_subdomain_policy(self):
        domain = 'missing.example.test'
        row = solve(request(['dmarc'], domain), {('_dmarc.' + DOMAIN, 'TXT'): ['"v=DMARC1; p=reject; sp=reject; np=none"'],
                    (domain, 'TXT'): wire(domain, 'TXT', rcode=dns.rcode.NXDOMAIN)})['dmarc']
        self.assertTrue(row['facts']['valid']); self.assertEqual('none', row['facts']['policy'])

    def test_tree_walk_does_not_stop_at_an_intermediate_parent_and_apply_its_sp(self):
        domain = 'missing.depart.example.test'
        row = solve(request(['dmarc'], domain), {
            ('_dmarc.depart.example.test', 'TXT'): ['"v=DMARC1; p=reject; sp=reject"'],
            ('_dmarc.example.test', 'TXT'): ['"v=DMARC1; p=none; np=none; psd=n"'],
            (domain, 'TXT'): wire(domain, 'TXT', rcode=dns.rcode.NXDOMAIN)})['dmarc']
        self.assertTrue(row['facts']['valid']); self.assertEqual('none', row['facts']['policy'])

    def test_mta_sts_mx_patterns_and_missing_or_broken_policy(self):
        records = {('_mta-sts.' + DOMAIN, 'TXT'): ['"v=STSv1; id=1"'], (DOMAIN, 'MX'): ['10 deep.mail.example.test.']}
        row = solve(request(['mta_sts']), records, policy={'state': 'available', 'text': 'version: STSv1\nmode: enforce\nmax_age: 86400\nmx: *.example.test\n'})['mta_sts']
        self.assertFalse(row['facts']['valid'])
        row = solve(request(['mta_sts']), records)['mta_sts']
        self.assertFalse(row['facts']['policyPresent']); self.assertFalse(row['facts']['valid'])
        row = solve(request(['mta_sts']), records, policy={'state': 'available', 'text': 'mode: enforce'})['mta_sts']
        self.assertTrue(row['facts']['policyPresent']); self.assertFalse(row['facts']['valid'])

    def test_http_policy_timeout_cannot_be_relabelled_as_invalid_policy(self):
        records = {('_mta-sts.' + DOMAIN, 'TXT'): ['"v=STSv1; id=1"']}
        row = solve(request(['mta_sts']), records, policy={'state': 'timeout', 'text': None})['mta_sts']
        self.assertEqual(('error', 'timeout', None), (row['status'], row['reasonCode'], row['facts']))

    def test_empty_successful_http_body_is_present_but_invalid_policy(self):
        records = {('_mta-sts.' + DOMAIN, 'TXT'): ['"v=STSv1; id=1"']}
        row = solve(request(['mta_sts']), records, policy={'state': 'available', 'text': ''})['mta_sts']
        self.assertEqual('observed', row['status'])
        self.assertTrue(row['facts']['policyPresent']); self.assertFalse(row['facts']['valid'])

    def test_wire_question_binding_and_truncation_are_checked(self):
        bad = wire('other.test', 'TXT'); bad['name'] = DOMAIN
        with self.assertRaises(InvalidInput): SnapshotResolver([bad])
        bad = wire(DOMAIN, 'TXT'); message = dns.message.from_wire(base64.b64decode(bad['wire'])); message.flags |= dns.flags.TC
        bad['wire'] = base64.b64encode(message.to_wire()).decode()
        with self.assertRaises(InvalidInput): SnapshotResolver([bad])

    def test_protocol_rejects_urls_credentials_unknown_fields_duplicates_and_noncanonical_targets(self):
        for domain in ['https://example.test', 'u:p@example.test', 'EXAMPLE.TEST', 'bücher.test', '127.0.0.1']:
            value = request(domain=domain)
            with self.assertRaises(InvalidInput): read(io.BytesIO(json.dumps(value).encode()))
        value = request(); value['url'] = 'http://127.0.0.1/secret'
        with self.assertRaises(InvalidInput): read(io.BytesIO(json.dumps(value).encode()))
        raw = json.dumps(request()).replace('"domain": "example.test"', '"domain":"example.test","domain":"example.test"')
        with self.assertRaises(InvalidInput): read(io.BytesIO(raw.encode()))


class PolicyFactsTests(unittest.TestCase):
    def spf(self, record, records=None):
        records = {**(records or {}), (DOMAIN, 'TXT'): ['"' + record + '"']}
        row = solve(request(['spf']), records)['spf']
        self.assertEqual('observed', row['status'])
        self.assertTrue(row['facts']['valid'])
        return row['facts']['authorization']

    def test_normal_provider_include_and_redirect_have_complete_minimized_authorization(self):
        records = {('provider.test', 'TXT'): ['"v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"']}
        for record in ['v=spf1 include:provider.test -all', 'v=spf1 redirect=provider.test']:
            with self.subTest(record=record):
                self.assertEqual({'complete': True, 'ipv4PassPrefixMinimum': 24, 'ipv6PassPrefixMinimum': 32},
                                 self.spf(record, records))

    def test_qualifiers_and_first_match_prevent_universal_negative_include_from_authorizing(self):
        records = {('open.test', 'TXT'): ['"v=spf1 +all"']}
        for qualifier in ['-', '~', '?']:
            with self.subTest(qualifier=qualifier):
                self.assertEqual({'complete': True, 'ipv4PassPrefixMinimum': None, 'ipv6PassPrefixMinimum': None},
                                 self.spf('v=spf1 ' + qualifier + 'include:open.test +all', records))
        self.assertEqual({'complete': True, 'ipv4PassPrefixMinimum': 0, 'ipv6PassPrefixMinimum': 0},
                         self.spf('v=spf1 include:open.test -all', records))

    def test_two_halves_merge_into_universal_and_a_prior_negative_removes_its_addresses(self):
        facts = self.spf('v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all')
        self.assertTrue(facts['complete']); self.assertEqual(0, facts['ipv4PassPrefixMinimum'])
        facts = self.spf('v=spf1 -ip4:0.0.0.0/1 ip4:0.0.0.0/0 -all')
        self.assertEqual(1, facts['ipv4PassPrefixMinimum']); self.assertIsNone(facts['ipv6PassPrefixMinimum'])
        facts = self.spf('v=spf1 -ip4:0.0.0.0/0 +all')
        self.assertIsNone(facts['ipv4PassPrefixMinimum']); self.assertEqual(0, facts['ipv6PassPrefixMinimum'])

    def test_redirect_does_not_override_earlier_negative_and_all_ignores_redirect(self):
        records = {('open.test', 'TXT'): ['"v=spf1 +all"']}
        facts = self.spf('v=spf1 -ip4:0.0.0.0/0 redirect=open.test', records)
        self.assertIsNone(facts['ipv4PassPrefixMinimum']); self.assertEqual(0, facts['ipv6PassPrefixMinimum'])
        self.assertEqual({'complete': True, 'ipv4PassPrefixMinimum': None, 'ipv6PassPrefixMinimum': None},
                         self.spf('v=spf1 redirect=open.test -all', records))

    def test_a_and_mx_dual_cidr_use_resolved_addresses_and_preserve_both_families(self):
        records = {(DOMAIN, 'A'): ['192.0.2.5'], (DOMAIN, 'AAAA'): ['2001:db8::1'],
                   (DOMAIN, 'MX'): ['10 mail.example.test.'], ('mail.example.test', 'A'): ['192.0.2.5'],
                   ('mail.example.test', 'AAAA'): ['2001:db8::1']}
        for mechanism in ['a', 'mx']:
            with self.subTest(mechanism=mechanism):
                self.assertEqual({'complete': True, 'ipv4PassPrefixMinimum': 0, 'ipv6PassPrefixMinimum': 0},
                                 self.spf('v=spf1 ' + mechanism + '/0//0 -all', records))

    def test_static_exists_uses_only_a_and_matches_both_address_families(self):
        for records, expected in [({('exists.test', 'A'): ['192.0.2.5']}, 0), ({}, None),
                                  ({('exists.test', 'AAAA'): ['2001:db8::1']}, None)]:
            with self.subTest(records=records):
                self.assertEqual({'complete': True, 'ipv4PassPrefixMinimum': expected, 'ipv6PassPrefixMinimum': expected},
                                 self.spf('v=spf1 exists:exists.test -all', records))

    def test_sender_macros_and_ptr_do_not_fabricate_complete_authorization(self):
        for mechanism in ['exists:%{i}.test', 'include:%{i}.test', 'ptr:ptr.test']:
            with self.subTest(mechanism=mechanism):
                facts = self.spf('v=spf1 ' + mechanism + ' -all', {('ptr.test', 'A'): ['192.0.2.5']})
                self.assertFalse(facts['complete'])
                self.assertIsNone(facts['ipv4PassPrefixMinimum']); self.assertIsNone(facts['ipv6PassPrefixMinimum'])

    def test_dynamic_child_failure_cannot_turn_later_parent_all_into_definite_pass(self):
        records = {('child.test', 'TXT'): ['"v=spf1 -exists:%{i}.test -all"']}
        facts = self.spf('v=spf1 include:child.test +all', records)
        self.assertFalse(facts['complete'])
        self.assertIsNone(facts['ipv4PassPrefixMinimum']); self.assertIsNone(facts['ipv6PassPrefixMinimum'])

    def test_confirmed_broad_authorization_survives_an_unrelated_dynamic_branch(self):
        facts = self.spf('v=spf1 ip4:0.0.0.0/0 include:%{i}.test -all')
        self.assertFalse(facts['complete']); self.assertEqual(0, facts['ipv4PassPrefixMinimum'])

    def test_analysis_budget_gives_explicit_incomplete_without_claiming_a_safe_empty_set(self):
        from spf_authorization import authorization
        fake = {'valid': True, 'record': 'v=spf1 ' + ' '.join(['ip4:192.0.2.1'] * 2049),
                'parsed': {'mechanisms': [{'mechanism': 'ip4', 'action': 'pass', 'value': '192.0.2.1'}] * 2049,
                           'redirect': None, 'all': 'fail'}}
        self.assertEqual({'complete': False, 'ipv4PassPrefixMinimum': None, 'ipv6PassPrefixMinimum': None},
                         authorization(fake, SnapshotResolver([])))

    def test_dmarc_legacy_sampling_including_invalid_values_is_separate_from_rfc9989_validity(self):
        for suffix, expected in [('', {'valid': True, 'value': 100}), ('; pct=0', {'valid': True, 'value': 0}),
                                 ('; pct=25', {'valid': True, 'value': 25}), ('; pct=100', {'valid': True, 'value': 100}),
                                 ('; pct=001', {'valid': True, 'value': 1}), ('; pct=101', {'valid': False, 'value': None}),
                                 ('; pct=-1', {'valid': False, 'value': None}), ('; pct=abc', {'valid': False, 'value': None})]:
            with self.subTest(suffix=suffix):
                row = solve(request(['dmarc']), {('_dmarc.' + DOMAIN, 'TXT'): ['"v=DMARC1; p=reject' + suffix + '"']})['dmarc']
                self.assertEqual('observed', row['status']); self.assertTrue(row['facts']['valid'])
                self.assertEqual(expected, row['facts']['legacyPercentage'])

    def test_sampling_is_read_from_the_selected_parent_not_unrelated_child_record(self):
        row = solve(request(['dmarc'], 'child.example.test'), {
            ('_dmarc.' + DOMAIN, 'TXT'): ['"v=DMARC1; p=reject; sp=reject; pct=10"']})['dmarc']
        self.assertEqual({'valid': True, 'value': 10}, row['facts']['legacyPercentage'])

    def test_static_exists_timeout_is_an_error_not_empty_safe_authorization(self):
        row = solve(request(['spf']), {(DOMAIN, 'TXT'): ['"v=spf1 exists:exists.test -all"']},
                    errors={('exists.test', 'A'): 'timeout'})['spf']
        self.assertEqual(('error', 'timeout', None), (row['status'], row['reasonCode'], row['facts']))

    def test_pass_sets_match_an_independent_address_by_address_oracle(self):
        import ipaddress
        import random
        randomizer = random.Random(7208)
        addresses = list(ipaddress.ip_network('192.0.2.0/24'))
        for _ in range(24):
            terms = [(randomizer.choice(['+', '-', '~', '?']),
                      ipaddress.ip_network('192.0.2.' + str(randomizer.randrange(256)) + '/' +
                                           str(randomizer.randrange(25, 33)), strict=False)) for _ in range(12)]
            expected = []
            for address in addresses:
                action = next((qualifier for qualifier, network in terms if address in network), '-')
                if action == '+':
                    expected.append(ipaddress.ip_network(str(address) + '/32'))
            prefixes = [network.prefixlen for network in ipaddress.collapse_addresses(expected)]
            facts = self.spf('v=spf1 ' + ' '.join(qualifier + 'ip4:' + str(network)
                                                for qualifier, network in terms) + ' -all')
            self.assertTrue(facts['complete'])
            self.assertEqual(min(prefixes) if prefixes else None, facts['ipv4PassPrefixMinimum'])
            self.assertIsNone(facts['ipv6PassPrefixMinimum'])


if __name__ == '__main__':
    result = unittest.main(exit=False).result
    usage = resource.getrusage(resource.RUSAGE_SELF)
    print(json.dumps({'tests': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
                      'peakRssKiB': usage.ru_maxrss, 'cpuSeconds': usage.ru_utime + usage.ru_stime}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
