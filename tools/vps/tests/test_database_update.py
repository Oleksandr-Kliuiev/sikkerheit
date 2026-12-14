"""The order, the refusals and the way back of the database update, against an invented server (no Docker)."""
from datetime import datetime, timedelta, timezone
import fcntl
import io
from itertools import count
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import database_update as tool

OLD = 'postgres:17.11-alpine3.24'
NEW = 'postgres:17.12-alpine3.24@sha256:' + 'b' * 64
PROJECT = 'sikkerheit-unit'
RUN = tool.run  # The tests replace it.
COMPOSE = f"""services:
  db-material:
    image: {OLD}
  db:
    image: {OLD}
  app:
    image: ${{SIKKERHEIT_IMAGE:-sikkerheit-vps:local}}
"""


class Server:
    """Two containers, their compose files and the rows. `broken` names what the new version does wrong."""

    def __init__(self, root, files):
        self.root, self.files, self.calls = root, files, []
        self.db = {'id': '1' * 64, 'image': OLD, 'running': True}
        self.app_running = True
        self.rows, self.jobs, self.databases, self.neighbors, self.images = ['public.organization|2|aa'], '0', 'postgres\nsikkerheit', [], [NEW]
        self.bind, self.mounted, self.settings_errors, self.by_hand, self.fails = [], {}, '0', False, None
        self.unchanged = f' Container {PROJECT}-db-1 Running \n'
        self.preview = f' Container {PROJECT}-db-1 Recreate \n Container {PROJECT}-db-1 Recreated \n Container 111111111111_{PROJECT}-db-1 Started \n'
        self.broken = set()

    def failing(self, name):
        return name in self.broken and self.db['image'] == NEW

    def container(self, service):
        database = service == 'db'
        running = self.db['running'] if database else self.app_running
        return {'Id': self.db['id'] if database else 'a' * 64,
                'State': {'Running': running, 'Status': 'running' if running else 'exited', 'Health': {'Status': 'unhealthy' if self.failing('start') else 'healthy'}},
                'Config': {'Image': self.db['image'] if database else 'sha256:app', 'Cmd': ['postgres'], 'Env': ['PG_VERSION=' + self.version(self.db['image']), 'PGDATA=/data'],
                           'Labels': {'com.docker.compose.project': PROJECT, 'com.docker.compose.service': service,
                                      'com.docker.compose.project.config_files': ','.join(str(f) for f in (self.files[:2] if database else self.files[2:]))}},
                'HostConfig': {'Memory': 2 if self.failing('settings') else 3 if self.by_hand and self.db['id'] == '1' * 64 else 1,
                               'PortBindings': {'8080/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '1'}]}},
                'Mounts': [{'Type': 'volume', 'Name': 'data', 'Source': '/x', 'Destination': '/var/lib/postgresql/data', 'RW': True}] + [
                    {'Type': 'bind', 'Source': str(path), 'Destination': '/etc/' + path.name, 'RW': False} for path in self.bind],
                'NetworkSettings': {'Networks': {PROJECT + '_database': {'Aliases': ['db']}}}}

    @staticmethod
    def version(image):
        return image.split(':')[1].split('-')[0]

    def run(self, command, *, data=None, stdout=subprocess.PIPE, env=None, timeout=None):
        words, answer = command[1:], b''
        if self.fails and self.fails():
            raise tool.UpdateError('command_failed_once')
        if words[0] == 'compose':
            if '--dry-run' in words:
                answer = (self.preview if data else self.unchanged).encode()
            else:
                self.calls.append('compose-up')
                text = self.files[0].read_text()
                image = next(line.split('image: ')[1] for line in text.splitlines() if 'image: postgres' in line)
                if image != self.db['image']:
                    self.db = {'id': str(len(self.calls)) * 64, 'image': image}
                self.db['running'] = not self.failing('start')
        elif words[0] == 'inspect':
            answer = json.dumps([self.container('db' if words[-1].endswith('-db-1') else 'app')]).encode()
        elif words[:2] == ['image', 'inspect']:
            if words[-1] not in self.images:
                raise tool.UpdateError('command_failed_docker_image')
            answer = json.dumps([{'Config': {'Env': ['PG_VERSION=' + self.version(words[-1])]}}]).encode()
        elif words[:2] == ['network', 'inspect']:
            names = [PROJECT + '-db-1', PROJECT + '-app-1', *self.neighbors]
            answer = json.dumps([{'Id': 'net', 'Containers': {name: {'Name': name} for name in names}}]).encode()
        elif words[0] in ('stop', 'start'):
            database = words[-1] in (self.db['id'], PROJECT + '-db-1')
            self.calls.append(words[0] + ('-db' if database else '-app'))
            if database:
                self.db['running'] = words[0] == 'start'
            else:
                self.app_running = words[0] == 'start'
        elif words[0] == 'run':
            self.calls.append('read-volume')
            if '/source' == words[-1]:
                answer = b'Database cluster state:               shut down\n'
            else:
                stdout.write(b'x' * (1024 ** 2 + 1))
                if 'copy' in self.broken:
                    raise tool.UpdateError('command_failed_docker_run')
        elif 'psql' in words:
            sql = data.decode()
            if sql == tool.ROWS:
                self.calls.append('rows')
                if self.failing('reading'):
                    raise tool.UpdateError('command_failed_docker_exec')
                answer = '\n'.join(self.rows + (['public.extra|1|bb'] if self.failing('rows') else [])).encode()
            elif sql == tool.RIGHTS:
                answer = json.dumps({'policies': 0 if self.failing('rights') else 38}).encode()
            else:
                known = {'show server_version': self.version(self.db['image']), 'pg_stat_ssl': '0/1', 'from job': self.jobs, 'from pg_database': self.databases,
                         'from pg_file_settings': self.settings_errors}
                answer = next(value for words, value in known.items() if words in sql).encode()
        elif 'cat' in words:
            answer = self.mounted[words[-1]]
        elif 'uname' in words:
            answer = b'x86_64\n'
        elif 'du' in words:
            answer = b'1024\t/var/lib/postgresql/data\n'
        return subprocess.CompletedProcess(command, 0, answer, b'')


class DatabaseUpdateTests(unittest.TestCase):
    def setUp(self):
        for request in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, request, signal.getsignal(request))
        self.invent()
        for target in (patch('database_update.run', side_effect=lambda *args, **options: self.server.run(*args, **options)), patch('database_update.time.sleep'),
                       patch.object(tool.Update, 'ready', side_effect=lambda _wait: self.server.app_running and not self.server.failing('ready')),
                       patch('builtins.print')):
            target.start()
            self.addCleanup(target.stop)

    def invent(self):
        """A server nobody has touched yet."""
        temporary = tempfile.TemporaryDirectory(prefix='sikkerheit-database-update-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / 'backups').mkdir()
        self.backup(minutes=5)
        self.files = [self.root / name for name in ('db/compose.yml', 'db/override.yml', 'app/compose.yml', 'app/override.yml')]
        for path in self.files:
            path.parent.mkdir(exist_ok=True)
            path.write_text(COMPOSE if path.name == 'compose.yml' else 'services: {}\n')
            path.chmod(0o640)
        self.server = Server(self.root, self.files)
        self.update = tool.Update(self.root, PROJECT, NEW, self.root / 'work', any_time=True)

    def backup(self, **age):
        at = datetime.now(timezone.utc) - timedelta(**age)
        (self.root / 'backups/status.json').write_text(json.dumps({'state': 'verified', 'at': at.isoformat()}))

    def images(self):
        return [line.split('image: ')[1] for path in (self.files[0], self.files[2]) for line in path.read_text().splitlines() if 'image: postgres' in line]

    def steps(self):
        return [step['step'] for step in json.loads((self.root / 'work/state.json').read_text())['steps']]

    def failed(self, reason):
        with self.assertRaises(tool.UpdateError) as caught:
            self.update.apply()
        self.assertEqual(str(caught.exception), reason)

    def works(self, image):
        """The database and the app run, and both compose files name the image of the database."""
        self.assertEqual((self.images(), self.server.db['image'], self.server.db['running'], self.server.app_running), ([image] * 4, image, True, True))

    def returned(self, reason, *broken):
        """The service works on the previous version again, with the original files, and the cause is still reported."""
        self.server.broken = set(broken)
        self.failed(reason)
        self.works(OLD)
        self.assertEqual(self.steps()[-3:], ['returning_after_' + reason, 'previous_database_works', 'service_ready_on_previous_version'])

    def test_update_keeps_the_order_the_app_and_a_cold_copy(self):
        report = self.update.apply()
        self.assertEqual(self.server.calls, ['stop-app', 'rows', 'stop-db', 'read-volume', 'read-volume', 'compose-up', 'rows', 'start-app'])
        self.assertEqual((report['state'], report['from'], report['to'], report['tables']), ('updated', '17.11', '17.12', 1))
        self.assertEqual(self.images(), [NEW] * 4)
        self.assertEqual({path.stat().st_mode & 0o777 for path in (self.files[0], self.files[2])}, {0o640})
        self.assertIn('sikkerheit-vps:local', self.files[0].read_text())
        work = self.root / 'work'
        self.assertEqual((work / 'compose-1.yml').read_text(), COMPOSE)
        self.assertEqual({path.stat().st_mode & 0o777 for path in work.iterdir()}, {0o600})
        self.assertEqual(report['coldCopy']['bytes'], (work / 'database-volume.tar').stat().st_size)
        self.assertEqual(json.loads((work / 'state.json').read_text())['coldCopy'], report['coldCopy'])

    def test_the_way_back_later_is_the_same_command_with_the_previous_image(self):
        self.update.apply()
        self.server.rows.append('public.report|1|cc')  # The service went on working with the new version.
        previous = OLD + '@sha256:' + 'c' * 64
        self.server.images.append(previous)
        report = tool.Update(self.root, PROJECT, previous, self.root / 'back', any_time=True).apply()
        self.assertEqual((report['from'], report['to'], report['tables']), ('17.12', '17.11', 2))
        self.assertEqual(self.images(), [previous] * 4)
        self.assertTrue(self.server.app_running)

    def test_a_failed_new_version_returns_the_previous_one(self):
        self.returned('database_did_not_become_healthy', 'start')
        self.assertIn('--- database log', (self.root / 'work/failure.txt').read_text())

    def test_changed_rows_rights_or_settings_return_the_previous_version(self):
        for reason, broken in (('database_rows_differ', 'rows'), ('database_rights_or_schema_differ', 'rights'), ('container_settings_differ', 'settings')):
            with self.subTest(reason):
                self.update.work = self.root / broken
                self.server.broken = {broken}
                self.failed(reason)
                self.assertEqual(self.images(), [OLD] * 4)
                self.assertTrue(self.server.app_running)

    def test_an_app_that_is_not_ready_is_stopped_before_the_way_back(self):
        self.returned('app_is_not_ready', 'ready')
        self.assertEqual(self.server.calls[-6:], ['stop-app', 'rows', 'stop-db', 'compose-up', 'rows', 'start-app'])

    def test_a_failure_before_the_database_is_touched_only_starts_the_app(self):
        with patch.object(tool.Update, 'rights', side_effect=tool.UpdateError('command_failed_docker_exec')):
            self.failed('command_failed_docker_exec')
        self.assertEqual(self.server.calls, ['stop-app', 'rows', 'start-app'])
        self.assertEqual(self.steps()[-1], 'service_ready_on_previous_version')

    def test_half_a_cold_copy_is_removed(self):
        self.returned('command_failed_docker_run', 'copy')
        self.assertFalse((self.root / 'work/database-volume.tar').exists())

    def test_a_full_disk_does_not_stop_the_way_back(self):
        real = tool.write

        def full(path, data, like=None):
            if path.name in ('state.json', 'failure.txt'):
                raise OSError(28, 'No space left on device')
            real(path, data, like)
        self.server.broken = {'start'}
        with patch('database_update.write', full):
            self.failed('database_did_not_become_healthy')
        self.assertEqual(self.images(), [OLD] * 4)
        self.assertTrue(self.server.app_running)

    def test_the_app_stays_stopped_when_its_new_rows_cannot_be_compared(self):
        real = tool.Update.start_app

        def lost(update):
            if self.server.db['image'] == OLD:
                return real(update)
            self.server.app_running, self.server.broken = True, {'reading'}
            raise tool.UpdateError('app_is_not_ready')
        with patch.object(tool.Update, 'start_app', lost):
            self.failed('rows_written_by_the_new_version_not_compared_app_left_stopped')
        self.assertEqual((self.server.db['image'], self.server.db['running'], self.server.app_running), (OLD, True, False))
        self.assertEqual(self.images(), [OLD] * 4)

    def failing_once(self, number, *, on_the_way_back=False):
        """The Docker call with this number fails, only once. The returned list tells whether it came to that call."""
        numbers, failed = count(), []

        def fails():
            if on_the_way_back and not any(step['step'].startswith('returning_after_') for step in self.update.steps):
                return False
            if next(numbers) == number:
                failed.append(number)
            return bool(failed) and len(failed) == 1 and failed.append(None) is None
        self.server.fails = fails
        return failed

    def test_one_failed_call_on_the_way_back_does_not_keep_the_service_down(self):
        for reason, broken in (('database_did_not_become_healthy', 'start'), ('app_is_not_ready', 'ready')):
            for number in count():
                with self.subTest(reason, call=number):
                    self.invent()
                    self.server.broken, reached = {broken}, self.failing_once(number, on_the_way_back=True)
                    self.failed(reason)
                    self.works(OLD)
                    self.assertEqual(self.steps()[-1], 'service_ready_on_previous_version')
                if not reached:
                    break
            self.assertGreater(number, 12)

    def test_one_failed_call_anywhere_leaves_a_working_service(self):
        for number in count():
            with self.subTest(call=number):
                self.invent()
                reached = self.failing_once(number)
                try:
                    self.update.apply()
                    self.works(NEW)
                except tool.UpdateError:
                    self.works(OLD)
            if not reached:
                break
        self.assertGreater(number, 20)
        self.works(NEW)

    def test_settings_changed_by_hand_do_not_keep_the_service_down(self):
        self.server.by_hand = True  # For example docker update: Compose does not see it, and no new container has it.
        self.failed('container_settings_differ')
        self.works(OLD)
        self.assertEqual(self.steps()[-4:], ['returning_after_container_settings_differ', 'previous_database_has_other_settings', 'previous_database_works',
                                             'service_ready_on_previous_version'])
        self.assertIn('"Memory": 3', (self.root / 'work/settings.json').read_text())

    def test_the_app_stays_stopped_when_the_old_rows_are_not_back(self):
        answers = iter([['a|1|x'], ['a|1|y'], ['a|1|y'], ['a|1|y']])
        with patch.object(tool.Update, 'rows', side_effect=lambda: next(answers)):
            self.failed('database_rows_differ')
        self.assertFalse(self.server.app_running)
        self.assertEqual(self.images(), [OLD] * 4)
        self.assertTrue((self.root / 'work/database-volume.tar').is_file())

    def interrupt(self, method, request):
        """The signal really arrives while this step works."""
        real = getattr(tool.Update, method)

        def interrupted(update, *args):
            signal.raise_signal(request)
            return real(update, *args)
        self.update.accept_stop_requests()
        return patch.object(tool.Update, method, interrupted)

    def test_a_stop_request_waits_for_the_step_and_returns_and_a_second_one_is_ignored(self):
        for request in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(request), self.interrupt('cold_copy', request):
                self.update.work, self.server.calls = self.root / request.name, []
                self.failed(f'stopped_by_signal_{int(request)}')
                self.assertEqual(self.server.calls, ['stop-app', 'rows', 'stop-db', 'read-volume', 'read-volume', 'stop-db', 'compose-up', 'rows', 'start-app'])
                self.works(OLD)
                self.assertEqual({signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)}, {signal.SIG_IGN})

    def test_a_stop_request_before_the_app_is_stopped_changes_nothing(self):
        with self.interrupt('preview', signal.SIGTERM):
            self.failed('stopped_by_signal_15')
        self.assertEqual(self.server.calls, [])

    def test_a_stop_request_during_the_last_step_is_too_late(self):
        with self.interrupt('start_app', signal.SIGTERM):
            self.assertEqual(self.update.apply()['state'], 'updated')
        self.assertEqual(self.steps()[-1], 'service_ready')

    def test_a_lost_console_does_not_stop_the_work(self):
        with patch('builtins.print', side_effect=BrokenPipeError):
            self.assertEqual(self.update.apply()['state'], 'updated')

    def test_every_reason_not_to_start_is_reported_and_nothing_changes(self):
        self.backup(minutes=61)
        self.server.jobs, self.server.databases = '1', 'postgres\nsikkerheit\nintegration_rehearsal_x'
        self.server.neighbors, self.server.images = ['integration-copy'], []
        self.files[2].write_text(COMPOSE.replace(OLD, 'postgres:17.10-alpine3.23'))
        self.failed('image_for_this_server_is_not_loaded,compose_file_names_another_image,another_container_uses_the_database,'
                    'release_rehearsal_database_present,job_is_running,verified_backup_of_the_last_hour_required')
        self.assertEqual(self.server.calls, [])
        self.assertFalse((self.root / 'work').exists())

    def test_compose_must_change_only_the_database(self):
        for extra in (f' Network {PROJECT}_database Recreate \n', f' Container {PROJECT}-app-1 Recreate \n', 'time="x" level=warning msg="y"\n'):
            with self.subTest(extra):
                self.server.preview = f' Container {PROJECT}-db-1 Recreate \n' + extra
                self.failed('compose_would_change_more_than_the_database')
        self.server.preview = self.server.unchanged
        self.failed('compose_would_not_replace_the_database')
        self.assertEqual(self.server.calls, [])

    def test_compose_files_changed_since_the_container_was_created_stop_the_update(self):
        self.server.unchanged = self.server.preview
        self.failed('compose_files_differ_from_the_running_database')
        self.assertEqual(self.server.calls, [])
        self.assertFalse((self.root / 'work').exists())

    def test_the_plan_asks_compose_before_there_is_a_backup_and_reports_what_it_answers(self):
        self.backup(hours=9)
        report = self.update.plan()
        self.assertEqual((report['refusals'], report['preview']), (['verified_backup_of_the_last_hour_required'], ['Recreate', 'Recreated', 'Started']))
        self.server.unchanged = self.server.preview
        self.assertEqual(self.update.plan()['refusals'], ['verified_backup_of_the_last_hour_required', 'compose_files_differ_from_the_running_database'])
        self.assertEqual(self.server.calls, [])

    def test_the_command_plan_prints_the_report_and_changes_nothing(self):
        arguments = ['database_update.py', 'plan', '--root', str(self.root), '--project', PROJECT, '--image', NEW, '--any-time']
        with patch.object(sys, 'argv', arguments), patch('builtins.print') as printed:
            tool.main()
        self.assertEqual(json.loads(printed.call_args.args[0])['refusals'], [])
        self.assertEqual((self.server.calls, self.images()), ([], [OLD] * 4))

    def test_settings_files_changed_since_the_database_started_stop_the_update(self):
        path = self.root / 'postgres.conf'

        def refusals(mounted=b'ssl = on\n', mode=0o644, errors='0'):
            path.chmod(mode)
            self.server.mounted, self.server.settings_errors = {'/etc/postgres.conf': mounted}, errors
            return self.update.read()['refusals']
        path.write_bytes(b'ssl = on\n')
        self.server.bind = [path]
        self.assertEqual(refusals(), [])
        for changed in ({'mounted': b'ssl = off\n'}, {'mode': 0o600}, {'errors': '1'}):
            with self.subTest(changed):
                self.assertEqual(refusals(**changed), ['database_settings_files_changed'])
        path.unlink()
        self.assertEqual(self.update.read()['refusals'], ['database_settings_files_changed'])

    def test_a_timeout_ends_the_command_with_its_children(self):
        channel = self.root / 'channel'
        os.mkfifo(channel)
        with io.FileIO(os.open(channel, os.O_RDONLY | os.O_NONBLOCK)) as reader:
            with self.assertRaisesRegex(tool.UpdateError, 'command_timeout_sh_-c'):
                RUN(['sh', '-c', f'exec 3>"{channel}"; echo works >&3; sleep 30 & wait'], timeout=1)
            self.assertEqual(reader.read(), b'works\n')
            for _ in range(200):  # The child holds the channel open as long as it lives, and then there is nothing to read yet: None.
                if reader.read() == b'':
                    return
                threading.Event().wait(.05)
            self.fail('the child still works')

    def test_a_command_answers_or_fails_with_its_own_words(self):
        self.assertEqual(RUN(['cat'], data=b'question').stdout, b'question')
        with self.assertRaises(tool.UpdateError) as caught:
            RUN(['sh', '-c', 'echo why >&2; exit 3'])
        self.assertEqual((str(caught.exception), caught.exception.detail), ('command_failed_sh_-c', b'why\n'))

    def test_a_backup_a_watch_or_a_release_goes_first(self):
        with (self.root / '.maintenance.lock').open('a') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            self.failed('maintenance_in_progress')
        self.assertEqual(self.server.calls, [])

    def test_only_an_exact_image_of_the_same_major_version(self):
        for image in (OLD, 'postgres:17-alpine', 'postgres:latest@sha256:' + 'b' * 64, 'other/postgres:17.12-alpine3.24@sha256:' + 'b' * 64):
            with self.subTest(image), self.assertRaisesRegex(tool.UpdateError, 'exact_postgres_image_with_digest_required'):
                tool.Update(self.root, PROJECT, image)
        major = NEW.replace('17.12', '18.1')
        self.server.images.append(major)
        self.assertIn('only_one_major_version', tool.Update(self.root, PROJECT, major, any_time=True).read()['refusals'])

    def test_only_the_two_database_lines_change(self):
        self.assertEqual(tool.replace_image(COMPOSE, OLD, NEW).count(NEW), 2)
        self.assertIsNone(tool.replace_image(COMPOSE, 'postgres:17.10-alpine3.23', NEW))
        with self.assertRaisesRegex(tool.UpdateError, 'two_database_image_lines_required'):
            tool.replace_image(COMPOSE.replace(OLD, 'postgres:17.10-alpine3.23', 1), OLD, NEW)

    def test_the_same_file_reported_with_a_docker_desktop_prefix_is_no_difference(self):
        def mounted(source):
            container = self.server.container('db')
            container['Mounts'] = [{'Type': 'bind', 'Source': source, 'Destination': '/etc/postgresql/sikkerheit.conf', 'RW': False}]
            return tool.shape(container)['mounts']
        self.assertEqual(mounted('/host_mnt/private/postgres.conf'), mounted('/private/postgres.conf'))
        self.assertNotEqual(mounted('/private/postgres.conf'), mounted('/other/postgres.conf'))

    def test_the_start_avoids_the_timers(self):
        def at(hour, minute):
            return tool.busy(datetime(2026, 12, 16, hour, minute, tzinfo=timezone.utc))
        for hour, minute in ((9, 1), (9, 22), (20, 47), (1, 22), (2, 46), (6, 31), (12, 31)):
            self.assertIsNone(at(hour, minute), (hour, minute))
        for hour, minute in ((9, 0), (9, 15), (9, 30), (9, 45), (9, 8), (9, 59)):
            self.assertEqual(at(hour, minute), 'start_1_to_7_minutes_after_a_quarter_hour', (hour, minute))
        for hour, minute in ((1, 31), (2, 1), (2, 31), (6, 6), (12, 7)):
            self.assertEqual(at(hour, minute), 'another_timer_works_now', (hour, minute))


if __name__ == '__main__':
    unittest.main()
