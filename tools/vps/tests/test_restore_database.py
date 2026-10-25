from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import restore_database as restore
from archive import sha256


class RestoreDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        (self.root / 'config').mkdir()
        (self.root / 'config/appsettings.vps.json').write_text('{"Jobs":{"Enabled":false}}')
        (self.root / 'database.dump').write_bytes(b'PGDMP-synthetic')
        (self.root / 'key-fixture').write_bytes(b'synthetic-protected-material')
        self.status = {'payloadVerified': True, 'replayRequired': True,
            'restoredConfigurationSha256': sha256(self.root / 'config/appsettings.vps.json')}
        self.manifest = {'restoreSince': datetime.now(timezone.utc).isoformat(), 'files': {
            name: sha256(self.root / name) for name in ('database.dump', 'key-fixture', 'config/appsettings.vps.json')}}
        self.ops = MagicMock(root=self.root, project='sikkerheit-restore-unit', environment={})
        self.ops.lock.return_value = nullcontext()
        self.ops.compose.side_effect = [subprocess.CompletedProcess([], 0, b'db\n'), subprocess.CompletedProcess([], 0, b'0')]
        self.write()

    def write(self):
        (self.root / 'restore-status.json').write_text(json.dumps(self.status))
        (self.root / 'manifest.json').write_text(json.dumps(self.manifest))

    def test_success_uses_one_transaction_tls_owner_and_keeps_replay_gate_closed(self):
        with patch.object(restore.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertEqual(restore.restore_database(self.ops), 0)
        args = run.call_args.args[0]
        self.assertIn('--single-transaction', args[-1])
        self.assertIn('--exit-on-error', args[-1])
        self.assertIn('PGSSLMODE=verify-full', args[-1])
        self.assertIn('-U sikkerheit_owner', args[-1])
        status = json.loads((self.root / 'restore-status.json').read_text())
        self.assertTrue(status['databaseImported'])
        self.assertTrue(status['replayRequired'])
        self.assertFalse((self.root / 'config/restore-gate.json').exists())

    def test_failed_transaction_never_marks_database_imported(self):
        with patch.object(restore.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, ['pg_restore'])):
            with self.assertRaises(subprocess.CalledProcessError): restore.restore_database(self.ops)
        self.assertNotIn('databaseImported', json.loads((self.root / 'restore-status.json').read_text()))

    def test_repeated_unverified_or_nonreplay_restore_stops_before_docker(self):
        for changes in ({'payloadVerified': False}, {'replayRequired': False}, {'databaseImported': True}):
            with self.subTest(changes=changes):
                saved = self.status.copy()
                self.status.update(changes)
                self.write()
                with self.assertRaises(ValueError): restore.restore_database(self.ops)
                self.ops.compose.assert_not_called()
                self.status = saved

    def test_running_web_or_nonempty_database_cannot_be_overwritten(self):
        for outputs in ([b'db\nweb\n'], [b'db\n', b'1']):
            with self.subTest(outputs=outputs), patch.object(restore.subprocess, 'run') as run:
                self.ops.compose.side_effect = [subprocess.CompletedProcess([], 0, value) for value in outputs]
                with self.assertRaises(ValueError): restore.restore_database(self.ops)
                run.assert_not_called()

    def test_modified_payload_and_stale_or_future_point_refused_before_import(self):
        original = self.manifest.copy()
        for delta in (timedelta(days=-15), timedelta(hours=1)):
            self.manifest['restoreSince'] = (datetime.now(timezone.utc) + delta).isoformat()
            self.write()
            with self.assertRaises(ValueError): restore.restore_database(self.ops)
        self.manifest = original
        self.write()
        (self.root / 'key-fixture').write_bytes(b'tampered')
        with self.assertRaises(ValueError): restore.restore_database(self.ops)
        self.ops.compose.assert_not_called()


if __name__ == '__main__': unittest.main()
