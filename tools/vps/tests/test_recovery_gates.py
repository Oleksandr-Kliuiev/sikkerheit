from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from activate_restore import activate
from check_backup import healthy


class RecoveryGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sikkerheit-recovery-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'config').mkdir()
        (self.root / 'config/restore-gate.json').write_text('{"state":"closed"}')
        self.now = datetime.now(timezone.utc)
        self.status = {'snapshotId': 'a' * 64, 'databaseImported': True, 'restoreSince': self.now.isoformat(),
                       'databaseImportedAt': self.now.isoformat(), 'replayRequired': True}
        self.report = {'drill': False, 'verification': {'passed': True}, 'since': self.now.isoformat(),
                       'startedAt': self.now.isoformat(), 'finishedAt': self.now.isoformat()}

    def write(self):
        (self.root / 'restore-status.json').write_text(json.dumps(self.status))
        (self.root / 'replay.json').write_text(json.dumps(self.report))

    def test_only_current_verified_real_replay_opens_the_gate(self):
        self.write()
        activate(self.root, self.root / 'replay.json')
        self.assertEqual(json.loads((self.root / 'config/restore-gate.json').read_text())['state'], 'ready')

    def test_drill_failure_wrong_point_or_stale_report_cannot_open_gate(self):
        for changes in ({'drill': True}, {'verification': {'passed': False}},
                        {'since': (self.now - timedelta(days=1)).isoformat()},
                        {'startedAt': (self.now - timedelta(days=1)).isoformat()}):
            with self.subTest(changes=changes):
                original = dict(self.report)
                self.report.update(changes)
                self.write()
                with self.assertRaises(ValueError): activate(self.root, self.root / 'replay.json')
                self.assertEqual(json.loads((self.root / 'config/restore-gate.json').read_text())['state'], 'closed')
                self.report = original

    def test_failed_or_stale_backup_is_unhealthy(self):
        path = self.root / 'status.json'
        for state, age, expected in [('verified', 0, True), ('failed', 0, False), ('verified', 27, False)]:
            path.write_text(json.dumps({'at': (self.now - timedelta(hours=age)).isoformat(), 'state': state, 'snapshotId': 'a' * 64}))
            self.assertEqual(healthy(path, self.now), expected)


if __name__ == '__main__': unittest.main()
