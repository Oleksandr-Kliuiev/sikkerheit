from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup
import heartbeat_setup
import pilot_common
import pilot_watch

BACKUP = 'https://hc-ping.com/11111111-1111-4111-8111-111111111111'
WATCH = 'https://hc-ping.com/22222222-2222-4222-8222-222222222222'
NOTICE = 'https://hc-ping.com/33333333-3333-4333-8333-333333333333'


def response(status=200):
    value = MagicMock()
    value.__enter__.return_value = MagicMock(status=status)
    return value


class HeartbeatTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / 'backup-credentials').mkdir()

    def write(self, value, mode=0o600):
        path = self.root / pilot_common.HEARTBEAT_FILE
        path.write_text(json.dumps(value))
        os.chmod(path, mode)

    def sent(self, opener):
        return opener.call_args[0][0]

    def test_without_a_file_nothing_is_sent(self):
        with patch('urllib.request.urlopen') as opener:
            self.assertFalse(pilot_common.heartbeat(self.root, 'backup'))
        opener.assert_not_called()

    def test_a_readable_file_or_a_foreign_url_is_refused(self):
        self.write({'backup': BACKUP}, 0o644)
        with patch('urllib.request.urlopen') as opener:
            self.assertFalse(pilot_common.heartbeat(self.root, 'backup'))
        self.write({'backup': 'https://example.com/11111111-1111-4111-8111-111111111111'})
        with patch('urllib.request.urlopen') as opener:
            self.assertFalse(pilot_common.heartbeat(self.root, 'backup'))
        opener.assert_not_called()

    def test_success_pings_the_url_and_failure_says_why_in_a_code(self):
        self.write({'backup': BACKUP})
        with patch('urllib.request.urlopen', return_value=response()) as opener:
            self.assertTrue(pilot_common.heartbeat(self.root, 'backup'))
        self.assertEqual(self.sent(opener).full_url, BACKUP)
        self.assertIsNone(self.sent(opener).data)
        with patch('urllib.request.urlopen', return_value=response()) as opener:
            pilot_common.heartbeat(self.root, 'backup', False, 'Backup_Capacity gate/closed!')
        self.assertEqual(self.sent(opener).full_url, BACKUP + '/fail')
        self.assertEqual(self.sent(opener).data, b'backup_capacity_gate_closed_')

    def test_a_failing_ping_never_reaches_the_job(self):
        self.write({'watch': WATCH})
        with patch('urllib.request.urlopen', side_effect=OSError('network down')):
            self.assertFalse(pilot_common.heartbeat(self.root, 'watch'))

    def run_watch(self, result=None, error=None):
        calls = []
        with patch.object(pilot_watch, 'heartbeat', side_effect=lambda *a: calls.append(a[1:])), \
                patch.object(pilot_watch, 'watch', return_value=result, side_effect=error), \
                patch.object(sys, 'argv', ['pilot_watch.py', '--root', str(self.root)]), \
                patch('sys.stdout', new=io.StringIO()), self.assertRaises(SystemExit):
            exec(compile(Path(pilot_watch.__file__).read_text().split("if __name__ == '__main__':")[1].replace('\n    ', '\n'), 'main', 'exec'), vars(pilot_watch))
        return calls

    def test_watch_reports_health_and_warnings(self):
        self.assertEqual(self.run_watch({'healthy': True, 'warnings': []}), [('watch', True, None), ('notice', True, None)])
        calls = self.run_watch({'healthy': False, 'reason': 'app_not_running', 'warnings': [{'code': 'aws_free_plan_ending'}]})
        self.assertEqual(calls, [('watch', False, 'app_not_running'), ('notice', False, 'aws_free_plan_ending')])

    def test_watch_does_not_judge_a_backup_in_progress(self):
        self.assertEqual(self.run_watch({'deferred': True}), [])

    def test_watch_reports_its_own_failure(self):
        self.assertEqual(self.run_watch(error=RuntimeError('boom')), [('watch', False, 'RuntimeError')])

    def run_backup(self, side_effect=None):
        calls = []
        operations = MagicMock()
        operations.backup.side_effect = side_effect
        operations.backup.return_value = 'snapshot'
        argv = ['backup.py', '--root', str(self.root), '--project', 'p', 'backup']
        with patch.object(backup, 'report_heartbeat', side_effect=lambda *a: calls.append(a[1:])), \
                patch.object(backup, 'Operations', return_value=operations), patch.object(sys, 'argv', argv), \
                patch('signal.signal'), patch('sys.stdout', new=io.StringIO()):
            try:
                backup.main()
            except ValueError:
                pass
        return calls

    def test_backup_reports_success_and_failure(self):
        self.assertEqual(self.run_backup(), [(True,)])
        self.assertEqual(self.run_backup(ValueError('backup_capacity_gate_closed')), [(False, 'backup_capacity_gate_closed')])


class SetupTests(unittest.TestCase):
    def test_the_remote_program_survives_a_shell_stores_a_private_file_and_pings(self):
        hits = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f'http://127.0.0.1:{server.server_port}/'
        urls = {'backup': base + 'a', 'watch': base + 'b', 'notice': base + 'c'}
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'backup-credentials').mkdir()
            output = io.StringIO()
            # `sh -c` parses the command line the way the shell at the far end of ssh does.
            with patch.object(heartbeat_setup, 'ask', return_value=urls), patch.object(heartbeat_setup, 'ROOT', folder), \
                    patch.object(heartbeat_setup, 'SSH', ('sh', '-c')), patch('sys.stdout', new=output):
                heartbeat_setup.main()
            stored = Path(folder) / pilot_common.HEARTBEAT_FILE
            self.assertEqual(json.loads(stored.read_text()), urls)
            self.assertEqual(stored.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(hits), ['/a', '/b', '/c'])
        self.assertEqual(json.loads(output.getvalue())['testPing'], {'backup': 200, 'watch': 200, 'notice': 200})

    def test_the_script_starts_the_way_the_runbook_runs_it(self):
        done = subprocess.run([sys.executable, '-I', '-c', 'import runpy,sys; runpy.run_path(sys.argv[1], run_name="check")', heartbeat_setup.__file__],
                              capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_only_real_ping_urls_and_one_url_per_check(self):
        with patch('getpass.getpass', side_effect=[BACKUP, WATCH, NOTICE]):
            self.assertEqual(heartbeat_setup.ask(), {'backup': BACKUP, 'watch': WATCH, 'notice': NOTICE})
        with patch('getpass.getpass', side_effect=[BACKUP, WATCH, '']):
            self.assertEqual(heartbeat_setup.ask(), {'backup': BACKUP, 'watch': WATCH})
        with patch('getpass.getpass', side_effect=['https://hc-ping.com/nope']), self.assertRaises(ValueError):
            heartbeat_setup.ask()
        with patch('getpass.getpass', side_effect=[BACKUP, BACKUP, '']), self.assertRaises(ValueError):
            heartbeat_setup.ask()


if __name__ == '__main__':
    unittest.main()
