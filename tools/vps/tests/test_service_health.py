import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import service_health

HEALTHY = {'report_failed': 0, 'report_stuck': 0, 'job_failed': 0, 'job_backlog': 0, 'tenants_active': 1,
           'tenants_fresh': 1, 'devices_recent': 4, 'devices_live': 2, 'weekly_missing': 0, 'monthly_missing': 0,
           'tenants_overdue': 0, 'devices_no_scan': 0}


def operations(*answers):
    calls = []
    queue = list(answers)

    def compose(*args, timeout=None):
        calls.append((args, timeout))
        answer = queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(stdout=answer)
    return SimpleNamespace(compose=compose), calls


class ProblemTests(unittest.TestCase):
    def test_a_healthy_service_has_no_problems(self):
        self.assertEqual(service_health.problems(HEALTHY), [])

    def test_individual_source_failures_are_visible_while_the_rest_are_live(self):
        fleet = {**HEALTHY, 'tenants_active': 40, 'tenants_fresh': 39, 'tenants_overdue': 1, 'devices_no_scan': 1}
        self.assertEqual(service_health.problems(fleet), ['service_tenant_overdue', 'service_agent_scans_stale'])

    def test_each_rule_has_its_own_code(self):
        cases = {
            'service_report_failed': {'report_failed': 1},
            'service_report_missing': {'weekly_missing': 2},
            'service_report_stuck': {'report_stuck': 1},
            'service_job_backlog': {'job_backlog': 3},
            'service_job_failed': {'job_failed': 1},
            'service_collection_stale': {'tenants_fresh': 0},
            'service_agents_silent': {'devices_live': 0},
        }
        for code, change in cases.items():
            with self.subTest(code=code):
                self.assertEqual(service_health.problems({**HEALTHY, **change}), [code])
        self.assertEqual(service_health.problems({**HEALTHY, 'monthly_missing': 1}), ['service_report_missing'])

    def test_nothing_to_watch_is_not_a_failure(self):
        # No connected tenant and no agent seen this month: a new installation, not a broken one.
        quiet = {**HEALTHY, 'tenants_active': 0, 'tenants_fresh': 0, 'devices_recent': 0, 'devices_live': 0}
        self.assertEqual(service_health.problems(quiet), [])

    def test_the_order_puts_reports_first(self):
        everything = {**HEALTHY, 'report_failed': 1, 'weekly_missing': 1, 'report_stuck': 1, 'job_backlog': 1,
                      'job_failed': 1, 'tenants_fresh': 0, 'devices_live': 0}
        self.assertEqual(service_health.problems(everything)[0], 'service_report_failed')
        self.assertEqual(len(service_health.problems(everything)), 7)


class ReadTests(unittest.TestCase):
    def test_reads_the_counts_through_the_administrator_socket_with_a_timeout(self):
        ops, calls = operations(json.dumps({**HEALTHY, 'extra': 'x'}).encode() + b'\n')
        self.assertEqual(service_health.read(ops), HEALTHY)
        args, timeout = calls[0]
        self.assertEqual(args[:9], ('exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'sikkerheit', '-Atq'))
        self.assertIn('ON_ERROR_STOP=1', args)
        self.assertEqual(timeout, 60)

    def test_one_slow_answer_is_repeated_once(self):
        ops, calls = operations(subprocess.TimeoutExpired('psql', 60), json.dumps(HEALTHY).encode())
        self.assertEqual(service_health.read(ops, pause=0), HEALTHY)
        self.assertEqual(len(calls), 2)

    def test_a_persistent_failure_is_one_code_without_details(self):
        ops, calls = operations(subprocess.CalledProcessError(2, 'psql', stderr=b'private'),
                                subprocess.CalledProcessError(2, 'psql', stderr=b'private'))
        with self.assertRaises(ValueError) as raised:
            service_health.read(ops, pause=0)
        self.assertEqual(str(raised.exception), 'service_health_unreadable')
        self.assertEqual(len(calls), 2)

    def test_a_missing_docker_is_not_repeated(self):
        ops, calls = operations(FileNotFoundError('docker'))
        with self.assertRaisesRegex(ValueError, 'service_health_unreadable'):
            service_health.read(ops, pause=0)
        self.assertEqual(len(calls), 1)

    def test_a_boolean_or_negative_count_cannot_pass_for_a_healthy_result(self):
        for invalid in (False, True, -1):
            with self.subTest(invalid=invalid):
                answer = json.dumps({**HEALTHY, 'report_failed': invalid}).encode()
                with self.assertRaisesRegex(ValueError, 'service_health_unreadable'):
                    service_health.read(operations(answer, answer)[0], pause=0)

    def test_an_incomplete_answer_is_refused(self):
        partial = {k: v for k, v in HEALTHY.items() if k != 'devices_live'}
        for answer in (b'', b'not json', json.dumps(partial).encode(), json.dumps({**HEALTHY, 'job_failed': '1'}).encode()):
            with self.subTest(answer=answer):
                ops, _ = operations(answer, answer)
                with self.assertRaisesRegex(ValueError, 'service_health_unreadable'):
                    service_health.read(ops, pause=0)


if __name__ == '__main__':
    unittest.main()
