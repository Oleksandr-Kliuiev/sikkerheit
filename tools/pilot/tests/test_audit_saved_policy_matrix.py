"""Regression checks for comparing saved, possibly older policy configurations."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import audit_saved_policy_matrix as matrix


class PolicyMatrixTests(unittest.TestCase):
    def test_missing_inactive_setting_and_missing_server_setting_are_distinct(self):
        config = matrix.configuration({'configuration': {'checks': {}, 'activeCheckIds': []}})
        self.assertEqual(matrix.label('LIN-001', config), 'выкл.; нет записи')
        self.assertEqual(matrix.label('SYS-001', config), 'нет записи')

    def test_active_without_setting_is_rejected(self):
        with self.assertRaises(ValueError):
            matrix.configuration({'configuration': {'checks': {}, 'activeCheckIds': ['LIN-001']}})

    def test_modes_do_not_imply_m365_007_collection(self):
        config = matrix.configuration({'configuration': {
            'checks': {'M365-007': {'assessmentMode': 'informational'},
                       'SYS-001': {'assessmentMode': 'assessed'}},
            'activeCheckIds': ['M365-007']}})
        self.assertEqual(matrix.label('M365-007', config), 'инфо*')
        self.assertEqual(matrix.label('SYS-001', config), 'сервер: оценка')


if __name__ == '__main__':
    unittest.main()
