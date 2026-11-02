import json
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pilot_common
import pilot_guard
import pilot_extend

ORIGINAL = {'format': 'sikkerheit-company-storage-v1', 'startsAt': '2026-10-22T08:37:31+00:00',
            'endsAt': '2026-11-05T08:37:31+00:00', 'recoveryUntil': '2026-12-31T08:37:31+00:00',
            'accountId': pilot_common.ACCOUNT, 'maxAccountBytes': 8_000_000_000}


def extended(**changes):
    value = {**ORIGINAL, 'endsAt': pilot_extend.ENDS_AT, 'recoveryUntil': pilot_extend.RECOVERY_UNTIL,
             'extension': {'approvedBy': 'owner'}}
    value.update(changes)
    return value


class ExtensionPlanTests(unittest.TestCase):
    def test_approved_extension_is_accepted(self):
        self.assertEqual(pilot_common.extended_plan(ORIGINAL, extended())['endsAt'], pilot_extend.ENDS_AT)

    def test_extension_without_owner_record_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'pilot_extension_mismatch'):
            pilot_common.extended_plan(ORIGINAL, extended(extension={}))

    def test_changed_limits_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'pilot_extension_mismatch'):
            pilot_common.extended_plan(ORIGINAL, extended(maxAccountBytes=9_000_000_000))

    def test_other_window_lengths_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'pilot_extension_mismatch'):
            pilot_common.extended_plan(ORIGINAL, extended(endsAt='2027-01-15T08:37:31+00:00'))

    def test_recovery_must_outlive_writes(self):
        with self.assertRaisesRegex(ValueError, 'pilot_extension_mismatch'):
            pilot_common.extended_plan(ORIGINAL, extended(recoveryUntil=pilot_extend.ENDS_AT))

    def test_new_dates_match_the_owner_decision(self):
        self.assertTrue(pilot_extend.ENDS_AT.startswith('2026-12-31'))
        self.assertTrue(pilot_extend.RECOVERY_UNTIL.startswith('2027-01-31'))
        self.assertIn('2026-12-31', pilot_extend.PILOT_END_UTC)
        self.assertIn('2026-12-31', pilot_extend.OBSERVATION_END_UTC)


class GuardWindowTests(unittest.TestCase):
    def test_original_window_still_allowed(self):
        self.assertTrue(pilot_guard.window_allowed(ORIGINAL))

    def test_extended_window_requires_owner_record(self):
        self.assertTrue(pilot_guard.window_allowed(extended()))
        self.assertFalse(pilot_guard.window_allowed(extended(extension={})))

    def test_arbitrary_windows_are_refused(self):
        self.assertFalse(pilot_guard.window_allowed({**ORIGINAL, 'endsAt': '2027-06-01T08:37:31+00:00'}))


if __name__ == '__main__':
    unittest.main()
