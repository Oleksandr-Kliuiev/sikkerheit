"""TLS missing/ambiguous data and partial execution must not become a successful security fact."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from transport_adapter.tls import arguments, normalize
from transport_adapter.protocol import InvalidTransportOutput

FP = 'a' * 64
DATE = '2030-01-02T03:04:57Z'
MAPPING = {'cipher_xc02f': {'rfc': 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'weak': False},
           'cipher_x2f': {'rfc': 'TLS_RSA_WITH_AES_128_CBC_SHA', 'weak': True}}


def fixture():
    def row(key, finding, severity='INFO'):
        return {'id': key, 'ip': 'tls-lab.example/127.0.0.1', 'port': '2200', 'severity': severity, 'finding': finding}
    return [row('TLS1', 'not offered'), row('TLS1_1', 'not offered'), row('TLS1_2', 'offered', 'OK'),
            row('TLS1_3', 'offered with final', 'OK'), row('cert_chain_of_trust', 'passed.', 'OK'),
            row('cert_trust', 'Ok via SAN and CN (SNI mandatory)', 'OK'),
            row('cert_notAfter', '2030-01-02 03:04'), row('cert_fingerprintSHA256', FP.upper()),
            row('cipher_xc02f', 'xc02f ECDHE-RSA-AES128-GCM-SHA256 ECDH 253 AESGCM 128 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'),
            row('scanTime', '18')]


class TlsAdapterTests(unittest.TestCase):
    def convert(self, rows, dates=None, **kwargs):
        return {r['checkId']: r for r in normalize(json.dumps(rows).encode(), 'tls-lab.example', '127.0.0.1', 2200,
                kwargs.pop('exit_code', 0), certificate_dates={FP: DATE} if dates is None else dates,
                cipher_map=MAPPING, **kwargs)}

    def test_valid_facts_preserve_seconds_and_no_raw_identity_certificate_or_addresses(self):
        result = self.convert(fixture())
        self.assertTrue(all(r['status'] == 'observed' for r in result.values()))
        self.assertEqual(DATE, result['certificate_expiry']['facts']['notAfter'])
        self.assertEqual(0, result['tls_ciphers']['facts']['weakCipherCount'])
        text = json.dumps(result)
        for private in ('tls-lab', FP, '127.0.0.1', 'ECDHE-RSA', 'certificate does'): self.assertNotIn(private, text)

    def test_cannot_invent_missing_seconds_or_use_different_certificate_timestamp(self):
        for dates in ({}, {'b' * 64: DATE}, {FP: '2030-01-02T03:05:57Z'}, {FP: 'not a date'}):
            result = self.convert(fixture(), dates=dates)
            self.assertEqual('error', result['certificate_expiry']['status'])
            self.assertIsNone(result['certificate_expiry']['facts'])

    def test_real_chain_and_hostname_failures_remain_false(self):
        rows = fixture(); rows[4].update(severity='CRITICAL', finding='failed self signed certificate.')
        rows[5].update(severity='HIGH', finding='certificate does not match supplied URI (same w/o SNI)')
        result = self.convert(rows)
        self.assertIs(result['certificate_chain']['facts']['trusted'], False)
        self.assertIs(result['certificate_hostname']['facts']['matches'], False)

    def test_duplicate_missing_and_unknown_protocol_results_do_not_become_false(self):
        for change in ('duplicate', 'missing', 'likely', 'warning'):
            rows = fixture()
            if change == 'duplicate': rows.append(copy.deepcopy(rows[0]))
            if change == 'missing': rows.pop(0)
            if change == 'likely': rows[0]['finding'] = 'likely not offered'
            if change == 'warning': rows[0]['severity'] = 'WARN'
            result = self.convert(rows)
            self.assertEqual('error', result['tls_protocols']['status'])
            self.assertIsNone(result['tls_protocols']['facts'])

    def test_known_tls13_downgrade_to_older_version_is_not_final_tls13_support(self):
        rows = fixture(); rows[3].update(severity='INFO', finding='not offered + downgraded to weaker protocol')
        self.assertIs(self.convert(rows)['tls_protocols']['facts']['tls13'], False)

    def test_not_enumerated_empty_or_unknown_cipher_sets_never_claim_zero_weak(self):
        rows = fixture()
        self.assertEqual('unsupported', self.convert(rows, enumeration_ran=False)['tls_ciphers']['status'])
        for change in ('empty', 'unknown', 'name', 'duplicate'):
            value = copy.deepcopy(rows)
            if change == 'empty': value.pop(8)
            if change == 'unknown': value[8]['id'] = 'cipher_xffff'
            if change == 'name': value[8]['finding'] = 'xc02f FAKE_CIPHER'
            if change == 'duplicate': value.append(copy.deepcopy(value[8]))
            self.assertEqual('error', self.convert(value)['tls_ciphers']['status'])

    def test_cipher_count_uses_bound_classification_not_info_severity(self):
        rows = fixture(); extra = copy.deepcopy(rows[8]); extra.update(id='cipher_x2f', finding='x2f AES128-SHA RSA AES 128 TLS_RSA_WITH_AES_128_CBC_SHA')
        rows.append(extra)
        self.assertEqual(1, self.convert(rows)['tls_ciphers']['facts']['weakCipherCount'])

    def test_multiple_certificate_variants_aggregate_trust_and_earliest_precise_expiry(self):
        rows = fixture(); originals = copy.deepcopy(rows[4:8]); rows = rows[:4] + rows[8:]
        for i in (1, 2):
            certs = copy.deepcopy(originals)
            for row in certs: row['id'] += f' <hostCert#{i}>'
            if i == 2:
                certs[0].update(severity='CRITICAL', finding='failed certificate has expired.')
                certs[2]['finding'] = '2029-01-02 03:04'; certs[3]['finding'] = 'B' * 64
            rows += certs
        result = self.convert(rows, dates={FP: DATE, 'b' * 64: '2029-01-02T03:04:01Z'})
        self.assertFalse(result['certificate_chain']['facts']['trusted'])
        self.assertEqual('2029-01-02T03:04:01Z', result['certificate_expiry']['facts']['notAfter'])

    def test_ambiguous_numbered_and_unnumbered_certificates_fail_closed(self):
        rows = fixture(); row = copy.deepcopy(rows[4]); row['id'] += ' <hostCert#1>'; rows.append(row)
        result = self.convert(rows)
        self.assertEqual('error', result['certificate_chain']['status'])

    def test_hostname_cn_only_warning_is_not_misrepresented_as_san_validation(self):
        rows = fixture(); rows[5].update(severity='MEDIUM', finding='via CN only')
        self.assertEqual('error', self.convert(rows)['certificate_hostname']['status'])

    def test_interrupted_footer_failed_exit_or_target_substitution_is_rejected(self):
        for change in ('interrupted', 'missing', 'duplicate', 'host', 'port'):
            rows = fixture()
            if change == 'interrupted': rows[-1].update(severity='WARN', finding='Scan interrupted')
            if change == 'missing': rows.pop()
            if change == 'duplicate': rows.append(copy.deepcopy(rows[-1]))
            if change == 'host': rows[0]['ip'] = 'other.example/127.0.0.1'
            if change == 'port': rows[0]['port'] = '443'
            with self.subTest(change=change), self.assertRaises(InvalidTransportOutput): self.convert(rows)
        for code in (1, 2, 13, -9, 124, True):
            with self.subTest(code=code), self.assertRaises(InvalidTransportOutput): self.convert(fixture(), exit_code=code)

    def test_typed_argv_has_no_phone_out_client_simulation_or_arbitrary_flags(self):
        for service, protocol in [('tls', None), ('https', None), ('smtp_starttls', 'smtp'), ('imap_starttls', 'imap')]:
            args = arguments('tls-lab.example', 2200, service)
            self.assertIn('--nodns', args); self.assertIn('none', args); self.assertIn('-e', args)
            self.assertNotIn('--phone-out', args); self.assertNotIn('-U', args); self.assertNotIn('-c', args)
            if protocol: self.assertEqual(protocol, args[args.index('--starttls') + 1])
        for hostname in ('--phone-out', 'name;id.example', 'https://x.example', 'a\nb.example'):
            with self.assertRaises(InvalidTransportOutput): arguments(hostname, 443, 'tls')
        self.assertEqual('[2001:4860:4860::8888]:443', arguments('2001:4860:4860::8888', 443, 'tls')[-1])

    def test_only_fixed_unbound_startup_capability_warning_is_metadata(self):
        warning = {'id': 'engine_problem', 'ip': '/', 'port': '443', 'severity': 'WARN',
                   'finding': 'No engine or GOST support via engine with your /usr/bin/openssl'}
        self.assertTrue(self.convert([warning, *fixture()])['certificate_chain']['facts']['trusted'])
        for field, value in [('id', 'cert_chain_of_trust'), ('finding', 'different startup condition'), ('port', '2200')]:
            bad = {**warning, field: value}
            with self.subTest(field=field), self.assertRaises(InvalidTransportOutput): self.convert([bad, *fixture()])
