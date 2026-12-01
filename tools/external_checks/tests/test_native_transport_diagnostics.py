import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import native_transport_diagnostics as diagnostics

CID = 'a' * 64
OWNER = 'b' * 32


def row(**changes):
    value = dict(runId='00000000-0000-4000-8000-000000000001', runState='completed', sourceKind='managed_runner',
        executionState='completed', reasonCode=None, startedAt='2026-10-30T12:00:00+00:00',
        deadlineAt='2026-10-30T12:01:30+00:00', finishedAt='2026-10-30T12:01:00+00:00', normalizations=1,
        tcpConnections=1, transferBytes=49152, reportPresent=True, manifestPresent=True,
        checks=[dict(checkId='ssh_algorithms', status='observed', reasonCode=None)], jobState='succeeded', jobAttempts=1, jobErrorClass=None)
    value.update(changes); return value


class TerminalDiagnosticTests(unittest.TestCase):
    def state(self, directory):
        root = Path(directory); (root / 'container.json').write_text(json.dumps({'id': CID, 'owner': OWNER})); return root

    def command(self, rows):
        def run(args):
            return (OWNER + '\n').encode() if args[1] == 'inspect' else (json.dumps(rows) + '\n').encode()
        return run

    def test_closed_state_is_fsynced_before_owned_database_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.state(directory); removed = []
            original_fsync = os.fsync
            with patch.object(diagnostics, '_run', side_effect=self.command([row()])), patch.object(diagnostics.os, 'fsync', wraps=original_fsync) as sync:
                def delete():
                    value = json.loads((root / 'terminal-diagnostic.json').read_text())
                    self.assertEqual('captured', value['status']); self.assertTrue(value['persistedBeforePgDelete'])
                    self.assertGreaterEqual(sync.call_count, 2); removed.append(True)
                result = diagnostics.capture_before_delete(root, CID, 'ssh-audit', delete)
            self.assertEqual([True], removed); self.assertTrue(result['pgRemoved'])
            self.assertEqual([], result['rows'][0]['failedPredicateNames'])
            self.assertEqual(0o600, (root / 'terminal-diagnostic.json').stat().st_mode & 0o777)

    def test_failed_execution_preserves_reason_and_exact_failed_predicates(self):
        failed = row(runState='failed', sourceKind=None, executionState='failed', reasonCode='normalizer_failed',
                     reportPresent=False, manifestPresent=False, checks=None, transferBytes=0)
        with tempfile.TemporaryDirectory() as directory:
            root = self.state(directory)
            with patch.object(diagnostics, '_run', side_effect=self.command([failed])):
                result = diagnostics.capture_before_delete(root, CID, 'testssl', lambda: None)
            self.assertEqual('captured', result['status']); self.assertEqual('normalizer_failed', result['rows'][0]['reasonCode'])
            self.assertEqual({'runCompleted', 'managedSource', 'executionCompleted', 'bytesPositive'},
                             set(result['rows'][0]['failedPredicateNames']))

    def test_query_failure_is_closed_and_persisted_before_verified_owned_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.state(directory); removed = []
            def delete():
                value = (root / 'terminal-diagnostic.json').read_text()
                self.assertNotIn('DO_NOT_PERSIST_SECRET', value); self.assertEqual('invalid', json.loads(value)['status']); removed.append(True)
            with patch.object(diagnostics, '_run', side_effect=[(OWNER + '\n').encode(), RuntimeError('DO_NOT_PERSIST_SECRET')]):
                result = diagnostics.capture_before_delete(root, CID, 'testssl', delete)
            self.assertEqual([True], removed); self.assertEqual('invalid', result['status']); self.assertTrue(result['pgRemoved'])

    def test_persistence_failure_still_cleans_verified_owned_pg_but_is_never_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.state(directory); removed = []
            with patch.object(diagnostics, '_run', side_effect=self.command([row()])), \
                    patch.object(diagnostics, '_atomic', side_effect=OSError('private disk detail')):
                result = diagnostics.capture_before_delete(root, CID, 'ssh-audit', lambda: removed.append(True))
            self.assertEqual([True], removed); self.assertEqual('invalid', result['status'])
            self.assertFalse(result['persistedBeforePgDelete']); self.assertTrue(result['pgRemoved'])

    def test_wrong_ownership_cannot_query_or_remove_a_foreign_container(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.state(directory); removed = []
            with patch.object(diagnostics, '_run', return_value=b'foreign-owner\n') as run:
                result = diagnostics.capture_before_delete(root, CID, 'testssl', lambda: removed.append(True))
            self.assertEqual(1, run.call_count); self.assertEqual([], removed); self.assertFalse(result['pgRemoved'])
            self.assertFalse(result['ownedContainerVerified']); self.assertEqual('invalid', result['status'])

    def test_existing_diagnostic_is_preserved_and_cannot_be_replaced_by_false_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.state(directory); path = root / 'terminal-diagnostic.json'; path.write_text('retained-original')
            with patch.object(diagnostics, '_run', side_effect=self.command([row()])):
                result = diagnostics.capture_before_delete(root, CID, 'ssh-audit', lambda: None)
            self.assertEqual('retained-original', path.read_text()); self.assertEqual('invalid', result['status'])

    def test_raw_fact_fields_never_reach_the_diagnostic_artifact(self):
        unsafe = row(checks=[dict(checkId='ssh_algorithms', status='observed', reasonCode=None, facts={'secret': 'DO_NOT_PERSIST_SECRET'})])
        with tempfile.TemporaryDirectory() as directory:
            root = self.state(directory)
            with patch.object(diagnostics, '_run', side_effect=self.command([unsafe])):
                result = diagnostics.capture_before_delete(root, CID, 'ssh-audit', lambda: None)
            self.assertEqual('invalid', result['status'])
            self.assertNotIn('DO_NOT_PERSIST_SECRET', (root / 'terminal-diagnostic.json').read_text())


if __name__ == '__main__': unittest.main()
