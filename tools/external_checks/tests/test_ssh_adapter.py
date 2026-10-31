"""Transport failures, binding and minimization must not turn into a clean SSH observation."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from transport_adapter.protocol import InvalidTransportOutput, read
from transport_adapter.ssh import arguments, normalize


def fixture():
    result = {'banner': {'protocol': '2.0', 'raw': 'PRIVATE_BANNER'}, 'target': '127.0.0.1:2222',
              'fingerprints': [{'hash': 'PRIVATE_FINGERPRINT'}], 'additional_notes': ['PRIVATE_NOTE']}
    for category, name in [('kex', 'mlkem768x25519-sha256'), ('key', 'rsa-sha2-512'),
                           ('enc', 'aes128-gcm@openssh.com'), ('mac', 'hmac-sha2-256-etm@openssh.com')]:
        result[category] = [{'algorithm': name, 'notes': {}}]
    result['key'][0]['keysize'] = 3072
    return result


class SshAdapterTests(unittest.TestCase):
    def convert(self, value, exit_code=0):
        return normalize(json.dumps(value).encode(), '127.0.0.1', 2222, exit_code)

    def test_current_algorithms_are_minimized_without_banner_fingerprint_or_target(self):
        row = self.convert(fixture())
        self.assertEqual({'weakAlgorithmCount': 0, 'hostKeyMinimumBits': 3072}, row['facts'])
        self.assertEqual({'checkId', 'status', 'reasonCode', 'facts'}, set(row))
        self.assertNotIn('PRIVATE', json.dumps(row))

    def test_failure_and_warning_exit_codes_are_valid_observations(self):
        for code in (2, 3):
            value = fixture(); value['enc'][0]['notes'] = {'warn': ['weak'], 'fail': ['obsolete']}
            self.assertEqual(1, self.convert(value, code)['facts']['weakAlgorithmCount'])

    def test_connection_error_timeout_kill_and_unknown_exit_never_become_observed(self):
        for code in (1, -1, -9, 124, 137, 255, True):
            with self.subTest(code=code), self.assertRaises(InvalidTransportOutput): self.convert(fixture(), code)

    def test_target_substitution_and_ssh1_are_rejected(self):
        for key in ('target', 'banner'):
            value = fixture(); value[key] = 'other:2222' if key == 'target' else {'protocol': '1.99'}
            with self.subTest(key=key), self.assertRaises(InvalidTransportOutput): self.convert(value)

    def test_missing_empty_or_duplicate_algorithm_categories_do_not_claim_clean_coverage(self):
        for change in ('missing', 'empty', 'duplicate'):
            value = fixture()
            if change == 'missing': del value['mac']
            elif change == 'empty': value['mac'] = []
            else: value['mac'].append(copy.deepcopy(value['mac'][0]))
            with self.subTest(change=change), self.assertRaises(InvalidTransportOutput): self.convert(value)

    def test_unknown_library_classification_does_not_become_known_weak_or_clean_count(self):
        value = fixture(); value['kex'][0]['notes'] = {'fail': ['using unknown algorithm']}
        self.assertIsNone(self.convert(value, 3)['facts']['weakAlgorithmCount'])

    def test_unmeasured_ec_key_and_mixed_key_set_do_not_invent_security_equivalent_sizes(self):
        for mixed in (False, True):
            value = fixture(); ec = {'algorithm': 'ssh-ed25519', 'notes': {}}
            value['key'] = value['key'] + [ec] if mixed else [ec]
            self.assertIsNone(self.convert(value)['facts']['hostKeyMinimumBits'])

    def test_invalid_key_size_and_notes_are_rejected(self):
        for invalid in (True, 0, -1, 32769, '3072'):
            value = fixture(); value['key'][0]['keysize'] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(InvalidTransportOutput): self.convert(value)
        value = fixture(); value['kex'][0]['notes'] = {'fail': 'not a list'}
        with self.assertRaises(InvalidTransportOutput): self.convert(value)

    def test_duplicate_keys_truncated_nonfinite_overlarge_and_deep_json_are_rejected(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":', b'{"x":NaN}', b' ' * 1048577,
                    b'[' * 20 + b'0' + b']' * 20, b'\xff'):
            with self.subTest(size=len(raw)), self.assertRaises(InvalidTransportOutput): read(raw)

    def test_error_and_unrecognized_top_level_reports_are_rejected(self):
        value = fixture(); value['error'] = 'PRIVATE_ERROR'
        with self.assertRaisesRegex(InvalidTransportOutput, '^invalid_transport_output$'): self.convert(value)

    def test_only_numeric_endpoint_and_bounded_integer_port_enter_fixed_no_stress_argv(self):
        args = arguments('127.0.0.1', 2222)
        self.assertIn('--skip-rate-test', args)
        self.assertNotIn('--dheat', args); self.assertNotIn('--conn-rate-test', args)
        self.assertEqual(['--port', '2222', '127.0.0.1'], args[-3:])
        for address, port in [('example.com', 22), ('--dheat', 22), ('127.0.0.1;id', 22),
                              ('fe80::1%eth0', 22), ('127.0.0.1', True), ('127.0.0.1', 65536)]:
            with self.subTest(address=address, port=port), self.assertRaises(InvalidTransportOutput): arguments(address, port)
