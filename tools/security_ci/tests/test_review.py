import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import InvalidTool
import review


class ExactNonsecretReviewTests(unittest.TestCase):
    def test_review_never_hides_a_finding_and_cannot_apply_after_one_byte_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'repository').mkdir(); source = root/'repository/test.cfg'
            original = b'SYNTHETIC-FIXTURE\n'; source.write_bytes(original)
            row = {'mode': 'worktree', 'locationFingerprint': 'a'*64, 'fileSha256': hashlib.sha256(original).hexdigest(),
                'lineRangeSha256': hashlib.sha256(original).hexdigest(), 'reasonCode': 'synthetic_noncredential_fixture'}
            value = {'schemaVersion': 'sikkerheit-ci-nonsecret-review-v1', 'entries': [row]}
            facts = {'findings': [{'path': 'test.cfg', 'startLine': 1, 'endLine': 1, 'locationFingerprint': 'a'*64}]}
            result = review.apply(copy.deepcopy(facts), 'worktree', root, value)
            self.assertEqual(1, len(result['findings'])); self.assertEqual(1, result['reviewedNonSecretLocations'])
            source.write_bytes(original + b'changed\n')
            self.assertEqual(0, review.apply(copy.deepcopy(facts), 'worktree', root, value)['reviewedNonSecretLocations'])
            source.write_bytes(original)
            self.assertEqual(0, review.apply(copy.deepcopy(facts), 'git-history', root, value)['reviewedNonSecretLocations'])

    def test_review_format_refuses_wildcards_duplicate_locations_and_freeform_reasons(self):
        valid = {'mode': 'worktree', 'locationFingerprint': 'a'*64, 'fileSha256': 'b'*64,
            'lineRangeSha256': 'c'*64, 'reasonCode': 'display_label_only'}
        cases = [[valid | {'locationFingerprint': '*'}], [valid, valid], [valid | {'reasonCode': 'accept_everything'}]]
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'review.json'
            for entries in cases:
                path.write_text(json.dumps({'schemaVersion': 'sikkerheit-ci-nonsecret-review-v1', 'entries': entries}))
                with self.assertRaises(InvalidTool): review.load(path)

    def test_current_review_is_explicit_and_contains_no_source_values(self):
        value = review.load(); self.assertTrue(value['entries'])
        self.assertTrue(all(set(row) == {'mode', 'locationFingerprint', 'fileSha256', 'lineRangeSha256', 'reasonCode'} for row in value['entries']))


if __name__ == '__main__': unittest.main()
