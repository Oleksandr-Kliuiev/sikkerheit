import json
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import nullcontext
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pilot_guard
import pilot_watch


class TimeoutRetryTests(unittest.TestCase):
    def test_timeout_then_success_repeats_once(self):
        calls = []
        def operation():
            calls.append(1)
            if len(calls) == 1:
                raise TimeoutError('sensitive detail')
            return 'ok'
        self.assertEqual(pilot_guard.retry_timeout(operation), 'ok')
        self.assertEqual(len(calls), 2)

    def test_persistent_timeout_is_not_accepted(self):
        with patch.object(pilot_guard, 'account_plan', side_effect=TimeoutError('sensitive')) as read:
            with self.assertRaises(TimeoutError):
                pilot_guard.retry_timeout(lambda: pilot_guard.account_plan({}))
            self.assertEqual(read.call_count, 2)

    def test_policy_failure_is_never_retried(self):
        with patch.object(pilot_guard, 'account_plan', side_effect=ValueError('free_plan_gate_closed')) as read:
            with self.assertRaisesRegex(ValueError, 'free_plan_gate_closed'):
                pilot_guard.retry_timeout(lambda: pilot_guard.account_plan({}))
            self.assertEqual(read.call_count, 1)

    def test_inventory_retry_counts_toward_budget(self):
        auth = {'accountId': 'synthetic', 'authorizationToken': 'synthetic'}
        storage = {'apiUrl': 'https://example.invalid'}
        responses = [TimeoutError('transient'), {'buckets': [{'bucketId': pilot_guard.B2_ID,
                     'bucketName': pilot_guard.B2_BUCKET}]}, {'files': []}, {'files': []}]
        with patch.object(pilot_guard, 'authorize', return_value=auth), \
             patch.object(pilot_guard, 'check_child', return_value=storage), \
             patch('b2_preflight.endpoint', return_value='example.invalid'), \
             patch.object(pilot_guard, 'request', side_effect=responses) as read:
            result = pilot_guard.usage({})
        self.assertEqual(result['requests'], 4)
        self.assertEqual(read.call_count, 4)

    def test_inventory_budget_includes_failed_attempts(self):
        auth = {'accountId': 'synthetic', 'authorizationToken': 'synthetic'}
        storage = {'apiUrl': 'https://example.invalid'}
        bucket = {'bucketId': pilot_guard.B2_ID, 'bucketName': pilot_guard.B2_BUCKET}
        def request(host, operation, token, payload):
            if operation == 'b2_list_buckets':
                return {'buckets': [bucket]}
            if operation == 'b2_list_unfinished_large_files':
                return {'files': []}
            cursor = str(request.calls)
            request.calls += 1
            return {'files': [], 'nextFileName': cursor, 'nextFileId': cursor}
        request.calls = 0
        with patch.object(pilot_guard, 'authorize', return_value=auth), \
             patch.object(pilot_guard, 'check_child', return_value=storage), \
             patch('b2_preflight.endpoint', return_value='example.invalid'), \
             patch.object(pilot_guard, 'request', side_effect=request) as read:
            with self.assertRaisesRegex(ValueError, 'inventory_budget_exceeded'):
                pilot_guard.usage({})
        self.assertEqual(read.call_count, 20)

    def test_persistent_timeout_still_stops_only_app(self):
        folder = tempfile.TemporaryDirectory(prefix='sikkerheit-watch-')
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        (root / 'backup-credentials').mkdir()
        plan = root / 'backup-credentials/pilot-plan.json'
        plan.write_text(json.dumps({'startsAt': '2026-10-22T08:37:31+00:00', 'endsAt': '2026-12-31T08:37:31+00:00'}))
        plan.chmod(0o600)
        operations = SimpleNamespace(root=root, lock=lambda: nullcontext())
        calls = []
        def compose(*args):
            calls.append(args)
            return SimpleNamespace(stdout=b'')
        operations.compose = compose
        with patch.object(pilot_watch, 'Operations', return_value=operations), \
             patch.object(pilot_watch, 'check', side_effect=TimeoutError('private')), \
             patch.object(pilot_watch, 'save'):
            result = pilot_watch.watch(Path('/unused'))
        self.assertFalse(result['healthy'])
        self.assertEqual(result['reason'], 'TimeoutError')
        self.assertTrue(result['ownAppStopConfirmed'])
        self.assertEqual(calls, [('stop', 'app'), ('ps', '--status', 'running', '--quiet', 'app')])


if __name__ == '__main__':
    unittest.main()
