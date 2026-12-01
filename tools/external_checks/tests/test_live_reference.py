"""Independent reference parsing/comparison negatives without network access or scanner dependencies."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from qualify_live_reference import txt_records, tags, compare


class ReferenceTests(unittest.TestCase):
    def test_txt_chunks_are_joined_without_treating_cname_or_comments_as_records(self):
        answer = '; header\nx.test. 60 IN CNAME other.test.\nother.test. 60 IN TXT "v=spf1 " "-all"\n'
        self.assertEqual(['v=spf1 -all'], txt_records(answer))

    def test_multiple_txt_records_remain_distinct(self):
        self.assertEqual(['v=DMARC1; p=reject', 'unrelated'], txt_records(
            'x.test. 60 IN TXT "v=DMARC1; p=reject"\nx.test. 60 IN TXT "unrelated"\n'))

    def test_duplicate_dmarc_tags_fail_instead_of_silently_selecting_one(self):
        with self.assertRaisesRegex(ValueError, 'duplicate_reference_tag'):
            tags('v=DMARC1; p=reject; p=none')

    def fixture(self):
        observation = {name: {'present': True} for name in ('spf', 'dmarc', 'tls_reporting')}
        observation['dmarc']['tags'] = {'p': 'reject', 'sp': 'quarantine'}
        observation['mta_sts'] = {'policyPresent': True, 'mode': 'enforce'}
        report = {'checks': [{'checkId': name, 'status': 'observed', 'facts': {'recordPresent': True}}
                             for name in ('spf', 'dmarc', 'tls_reporting')]}
        report['checks'][1]['facts'].update({'policy': 'reject', 'subdomainPolicy': 'quarantine'})
        report['checks'] += [{'checkId': 'mta_sts', 'status': 'observed', 'facts': {'policyPresent': True, 'mode': 'enforce'}},
                             {'checkId': 'dnssec', 'status': 'unsupported', 'facts': None}]
        return report, observation

    def test_valid_reference_compares_only_explicit_minimized_facts(self):
        report, observation = self.fixture()
        assertions = compare(report, observation)
        self.assertIn('dmarc.policy', assertions)
        self.assertIn('mta_sts.mode', assertions)
        self.assertNotIn('spf.authorization', assertions)

    def test_presence_policy_mode_status_and_dnssec_substitution_are_detected(self):
        report, observation = self.fixture()
        for change in ('presence', 'policy', 'mode', 'status', 'dnssec'):
            value = copy.deepcopy(report)
            if change == 'presence': value['checks'][0]['facts']['recordPresent'] = False
            if change == 'policy': value['checks'][1]['facts']['policy'] = 'none'
            if change == 'mode': value['checks'][3]['facts']['mode'] = 'testing'
            if change == 'status': value['checks'][0]['status'] = 'error'
            if change == 'dnssec': value['checks'][4]['status'] = 'observed'
            with self.subTest(change=change), self.assertRaises(ValueError): compare(value, observation)

    def test_absent_records_compare_without_claiming_validity_or_dnssec(self):
        report, observation = self.fixture()
        for row in report['checks'][:3]: row['facts']['recordPresent'] = False
        for name in ('spf', 'dmarc', 'tls_reporting'): observation[name]['present'] = False
        report['checks'][3]['facts'] = {'policyPresent': False, 'mode': None}
        observation['mta_sts'] = {'policyPresent': False, 'mode': None}
        self.assertIn('dnssec.unsupported', compare(report, observation))


if __name__ == '__main__':
    unittest.main()
