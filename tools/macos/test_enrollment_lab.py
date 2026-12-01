"""Keychain absence is a prerequisite for touching the actual installed-agent namespace."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest

SPEC = importlib.util.spec_from_file_location('enrollment_lab', Path(__file__).with_name('enrollment_lab.py'))
LAB = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(LAB)


class EnrollmentLabTests(unittest.TestCase):
    def check_codes(self, codes):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            api = 'SecItemCopyMatching' if args[1] == 'find-key' else 'SecKeychainSearchCopyNext'
            return SimpleNamespace(returncode=codes[len(calls) - 1], stdout='',
                stderr='security: ' + api + ': The specified item could not be found in the keychain.')
        return SimpleNamespace(run=run), calls

    def test_requires_both_items_absent_and_uses_only_metadata_reads(self):
        common, calls = self.check_codes([1, 44])
        self.assertTrue(LAB.default_tags_absent(common))
        self.assertEqual([c[1] for c in calls], ['find-key', 'find-generic-password'])
        self.assertTrue(all(c[-1] == '/Library/Keychains/System.keychain' for c in calls))
        self.assertTrue(all('-w' not in c and '-g' not in c for c in calls))

    def test_existing_or_unreadable_item_refuses_before_further_queries(self):
        for codes in [[0], [44], [1, 0], [1, 36]]:
            common, calls = self.check_codes(codes)
            with self.assertRaises(RuntimeError): LAB.default_tags_absent(common)
            self.assertEqual(len(calls), len(codes))

    def test_exit_failure_without_exact_missing_item_proof_is_rejected(self):
        for stderr, stdout in [('User interaction is not allowed.', ''), ('', ''),
                               ('security: SecItemCopyMatching: The specified item could not be found in the keychain.', 'metadata')]:
            common = SimpleNamespace(run=lambda *a, **k: SimpleNamespace(returncode=1, stdout=stdout, stderr=stderr))
            with self.assertRaises(RuntimeError): LAB.default_tags_absent(common)


if __name__ == '__main__': unittest.main()
