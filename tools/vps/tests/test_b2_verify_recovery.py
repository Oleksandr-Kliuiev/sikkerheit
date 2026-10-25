import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import b2_verify_recovery as recovery


class RecoveredRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.live, self.history = self.root / 'live', self.root / 'history'
        self.live.mkdir()
        self.history.mkdir()
        self.ids = ['a' * 64, 'b' * 64]
        (self.live / 'result.json').write_text(json.dumps({'basicResticPassed': True, 'snapshots': self.ids}))
        (self.history / 'result.json').write_text(json.dumps({'storageHistoryChecksPassed': True}))
        (self.history / 'recovered-repository').mkdir()

    def verify(self, callback):
        with patch.object(recovery, 'private_json', return_value={}), \
                patch.object(recovery, 'environment', return_value={'RESTIC_REPOSITORY': 'fixed-lab-repository'}), \
                patch.object(recovery.subprocess, 'run', side_effect=callback) as command:
            return recovery.verify(Path('unused'), self.live, self.history, 'restic'), command.call_args_list

    def restic(self, args, **kwargs):
        output = b''
        if 'snapshots' in args:
            output = json.dumps([{'id': item} for item in self.ids]).encode()
        if 'restore' in args:
            target = Path(args[args.index('--target') + 1])
            target.mkdir()
            expected = recovery.PAYLOAD if args[args.index('restore') + 1] == self.ids[0] else recovery.PAYLOAD + b'second snapshot\n'
            (target / 'fixture.txt').write_bytes(expected)
        return subprocess.CompletedProcess(args, 0, output, b'')

    def test_real_verification_sequence_checks_both_snapshots_and_restores_without_qualifying_independent_recovery(self):
        result, calls = self.verify(self.restic)
        self.assertTrue(result['historyRestorePassed'])
        self.assertTrue(result['repairedLiveRepositoryVerified'])
        self.assertFalse(result['independentRecoveryVerified'])
        self.assertFalse(result['resticQualified'])
        self.assertEqual(len(calls), 6)
        self.assertFalse(any('--no-lock' in call.args[0] for call in calls))

    def test_corrupt_historical_payload_prevents_success_and_live_operations(self):
        def corrupt(args, **kwargs):
            result = self.restic(args, **kwargs)
            if 'restore' in args:
                (Path(args[args.index('--target') + 1]) / 'fixture.txt').write_bytes(b'corrupt')
            return result
        result, calls = self.verify(corrupt)
        self.assertFalse(result['historyRestorePassed'])
        self.assertEqual(result['phase'], 'historical_restore_1')
        self.assertEqual(len(calls), 3)

    def test_failed_prior_guard_and_existing_output_do_not_run_restic_or_overwrite(self):
        (self.history / 'result.json').write_text(json.dumps({'storageHistoryChecksPassed': False}))
        with patch.object(recovery.subprocess, 'run') as command:
            with self.assertRaises(ValueError): recovery.verify(Path('unused'), self.live, self.history, 'restic')
            command.assert_not_called()
        (self.history / 'result.json').write_text(json.dumps({'storageHistoryChecksPassed': True}))
        path = self.history / 'recovery-check.json'
        path.write_text('existing report')
        with patch.object(recovery, 'private_json', return_value={}), patch.object(recovery, 'environment', return_value={}), \
                patch.object(recovery.subprocess, 'run') as command:
            with self.assertRaises(FileExistsError): recovery.verify(Path('unused'), self.live, self.history, 'restic')
            command.assert_not_called()
        self.assertEqual(path.read_text(), 'existing report')

    def test_timeout_records_safe_phase_without_raw_output_or_retry(self):
        result, calls = self.verify(lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired('secret', 90)))
        self.assertFalse(result['historyRestorePassed'])
        self.assertEqual(result['phase'], 'historical_repository_full_check')
        self.assertEqual(len(calls), 1)
        self.assertNotIn('secret', json.dumps(result))


if __name__ == '__main__': unittest.main()
