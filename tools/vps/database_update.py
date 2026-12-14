#!/usr/bin/env python3
"""Minor update of the VPS database container. The way back is the same command with the previous image.

The data directory stays: releases of one PostgreSQL major version share its format. `plan` only reads. `apply` takes the
maintenance lock, stops the app, records a fingerprint of every row and right, stops the database cleanly, keeps a cold
copy of its volume, writes the new image line into the compose files and lets Compose create only the database container
again. The app container itself is never replaced, only stopped and started. A failure on the way returns the previous
image by itself. The order on the server and the manual steps: docs/dev/vps-database-update.md.
"""
import argparse
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

# A tag can be rebuilt under the same name, so only an exact digest is accepted.
IMAGE = re.compile(r'postgres:(\d+)\.(\d+)-alpine\d+\.\d+@sha256:[0-9a-f]{64}')
IMAGE_ENV = ('PG_VERSION=', 'PG_SHA256=', 'GOSU_VERSION=', 'DOCKER_PG_LLVM_DEPS=')
# UTC minutes of the day when other timers work: the nightly backup and the Atera coverage import.
BUSY = ((90, 165), (365, 385), (725, 745))
BACKUP_MAX_AGE = timedelta(hours=1)
STOP_REQUESTS = (signal.SIGTERM, signal.SIGINT)

ROWS = r"""
set timezone = 'UTC';
select format('select %L, count(*), md5(coalesce(string_agg(h, '''' order by h collate "C"), '''')) from (select md5(t::text) h from %I.%I t) s',
              n.nspname || '.' || c.relname, n.nspname, c.relname)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where c.relkind in ('r', 'p', 'm') and n.nspname !~ '^pg_' and n.nspname <> 'information_schema' order by 1 \gexec
select 'sequence ' || schemaname || '.' || sequencename, coalesce(last_value, 0), '' from pg_sequences order by 1;
"""
RIGHTS = """
select json_build_object(
 'roles', (select json_agg(x order by x.rolname) from (select rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin,
   rolreplication, rolbypassrls, rolconfig from pg_roles where rolname !~ '^pg_') x),
 'tables', (select json_agg(x order by x.name) from (select c.oid::regclass::text as name, c.relkind, c.relrowsecurity, c.relforcerowsecurity,
   pg_get_userbyid(c.relowner) as owner, c.relacl::text from pg_class c join pg_namespace n on n.oid = c.relnamespace
   where c.relkind in ('r', 'p', 'v', 'm', 'S') and n.nspname !~ '^pg_' and n.nspname <> 'information_schema') x),
 'policies', (select json_agg(x order by x.schemaname, x.tablename, x.policyname) from pg_policies x),
 'indexes', (select json_agg(x order by x.name) from (select indexrelid::regclass::text as name, indisvalid, indisready, pg_get_indexdef(indexrelid) as def
   from pg_index i join pg_class c on c.oid = i.indrelid join pg_namespace n on n.oid = c.relnamespace where n.nspname !~ '^pg_') x),
 'constraints', (select json_agg(x order by x.name, x.owner) from (select conname as name, conrelid::regclass::text as owner, convalidated, pg_get_constraintdef(oid) as def
   from pg_constraint where conrelid <> 0 and connamespace::regnamespace::text !~ '^pg_') x),
 'functions', (select json_agg(x order by x.name) from (select p.oid::regprocedure::text as name, prosecdef, proacl::text, md5(prosrc) as body
   from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname !~ '^pg_' and n.nspname <> 'information_schema') x),
 'triggers', (select json_agg(x order by x.name, x.owner) from (select tgname as name, tgrelid::regclass::text as owner, tgenabled, pg_get_triggerdef(oid) as def
   from pg_trigger where not tgisinternal) x))
"""


class UpdateError(Exception):
    """A closed reason code to print. The detail may contain private values, so it only goes to the private work directory."""

    def __init__(self, reason, detail=b''):
        super().__init__(reason)
        self.detail = detail


def need(condition, reason, detail=b''):
    if not condition:
        raise UpdateError(reason, detail)


def cause(error):
    return str(error) if isinstance(error, UpdateError) else type(error).__name__


def run(command, *, data=None, stdout=subprocess.PIPE, env=None, timeout=120):
    name = '_'.join(command[:2])
    # In its own session, so that Ctrl+C or a closed terminal reaches this tool only and not a half-done Docker command.
    with subprocess.Popen(command, stdin=subprocess.DEVNULL if data is None else subprocess.PIPE, stdout=stdout, stderr=subprocess.PIPE,
                          env=env, start_new_session=True) as process:
        try:
            output, errors = process.communicate(data, timeout=timeout)
        except BaseException as error:
            # Compose is a child of the docker command: left alive, it would work against the next command.
            with suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, signal.SIGKILL)
            if isinstance(error, subprocess.TimeoutExpired):
                raise UpdateError('command_timeout_' + name) from error
            raise
    need(process.returncode == 0, 'command_failed_' + name, errors)
    return subprocess.CompletedProcess(command, 0, output, errors)


def busy(now):
    """A reason not to start at this moment, or None. The watch takes the same lock at every quarter of an hour."""
    minutes = now.hour * 60 + now.minute
    if any(first <= minutes < last for first, last in BUSY):
        return 'another_timer_works_now'
    return None if 1 <= now.minute % 15 <= 7 else 'start_1_to_7_minutes_after_a_quarter_hour'


def replace_image(text, current, target):
    """Exactly the two lines of compose.yml (db-material and db); anything else is not the file this tool knows."""
    found = re.compile(r'(?m)^(\s+image: )' + re.escape(current) + r'[ \t]*$')
    changed, count = found.subn(lambda match: match.group(1) + target, text)
    if count == 0:
        return None
    need(count == 2, 'two_database_image_lines_required')
    return changed


def shape(container):
    """Everything that must survive the new container: the settings without names, addresses and the image's own variables."""
    host, config = container['HostConfig'], container['Config']
    return {
        'host': {key: host.get(key) or None for key in ('Memory', 'NanoCpus', 'RestartPolicy', 'LogConfig', 'CapAdd', 'CapDrop', 'SecurityOpt',
                                                        'PortBindings', 'Privileged', 'ReadonlyRootfs', 'NetworkMode', 'Tmpfs')},
        'command': config.get('Cmd'), 'entrypoint': config.get('Entrypoint'), 'user': config.get('User') or None, 'stop': config.get('StopSignal'),
        'health': {key: (config.get('Healthcheck') or {}).get(key) for key in ('Test', 'Interval', 'Timeout', 'Retries')},
        'environment': sorted(value for value in config.get('Env') or [] if not value.startswith(IMAGE_ENV)),
        # Docker Desktop (local rehearsals) names the same file now with and now without this prefix.
        'mounts': sorted((m['Type'], m.get('Name') or m['Source'].removeprefix('/host_mnt'), m['Destination'], m['RW']) for m in container['Mounts']),
        'networks': {name: sorted(a for a in value.get('Aliases') or [] if not container['Id'].startswith(a))
                     for name, value in container['NetworkSettings']['Networks'].items()},
    }


def write(path, data, like=None):
    """Replace a file in one step, with the owner and mode it had."""
    partial = path.with_name(path.name + '.partial')
    partial.unlink(missing_ok=True)
    with partial.open('xb') as output:
        os.fchmod(output.fileno(), like.st_mode & 0o777 if like else 0o600)
        if like and (like.st_uid, like.st_gid) != (os.fstat(output.fileno()).st_uid, os.fstat(output.fileno()).st_gid):
            os.fchown(output.fileno(), like.st_uid, like.st_gid)
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    partial.replace(path)


class Update:
    def __init__(self, root, project, image, work=None, any_time=False):
        self.root = Path(root).resolve(strict=True)
        need(re.fullmatch(r'sikkerheit-[a-z0-9-]{1,48}', project), 'explicit_sikkerheit_project_required')
        need(IMAGE.fullmatch(image), 'exact_postgres_image_with_digest_required')
        self.project, self.image, self.any_time = project, image, any_time
        self.target = '.'.join(IMAGE.fullmatch(image).groups())
        self.work = Path(work) if work else None
        self.started = time.monotonic()
        self.steps, self.copy, self.stop = [], None, None

    # --- Docker and PostgreSQL

    def docker(self, *args, **options):
        return run(['docker', *args], **options).stdout

    def container(self, service):
        value = json.loads(self.docker('inspect', '--type', 'container', f'{self.project}-{service}-1'))[0]
        labels = value['Config']['Labels']
        need(labels.get('com.docker.compose.project') == self.project and labels.get('com.docker.compose.service') == service, 'foreign_container')
        return value

    @staticmethod
    def compose_files(container):
        return [Path(name) for name in container['Config']['Labels']['com.docker.compose.project.config_files'].split(',')]

    def compose(self, files, *args, data=None):
        command = ['docker', 'compose', '--project-name', self.project, '--project-directory', str(self.compose_files(self.db)[0].parent)]
        for name in files:
            command += ['--file', str(name)]
        return run([*command, *args, 'up', '--detach', '--no-deps', '--pull', 'never', 'db'], data=data, timeout=180,
                   env={**os.environ, 'SIKKERHEIT_ROOT': str(self.root), 'SIKKERHEIT_PROJECT': self.project})

    def psql(self, sql, database='sikkerheit'):
        return self.docker('exec', '-i', f'{self.project}-db-1', 'psql', '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', database,
                           data=sql.encode(), timeout=300).decode().strip()

    def version(self):
        return self.psql('show server_version').split()[0]

    def read_network(self):
        return json.loads(self.docker('network', 'inspect', f'{self.project}_database'))[0]

    def rows(self):
        return self.psql(ROWS).splitlines()

    def rights(self):
        return json.loads(self.psql(RIGHTS))

    def ready(self, wait):
        binding = self.app['HostConfig']['PortBindings']['8080/tcp'][0]
        hosts = json.loads((self.root / 'config/appsettings.vps.json').read_text())['Hosting']['PortalHosts']
        until = time.monotonic() + wait
        while True:
            connection = http.client.HTTPConnection(binding.get('HostIp') or '127.0.0.1', int(binding['HostPort']), timeout=5)
            try:
                connection.request('GET', '/ready', headers={'Host': hosts[0]})
                if connection.getresponse().status == 200:
                    return True
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            if time.monotonic() >= until:
                return False
            time.sleep(1)

    def healthy(self):
        until = time.monotonic() + 120
        while True:
            state = self.container('db')['State']
            if state['Running'] and (state.get('Health') or {}).get('Status') == 'healthy':
                return
            need(time.monotonic() < until and state['Status'] not in ('exited', 'dead', 'restarting'), 'database_did_not_become_healthy')
            time.sleep(.5)

    # --- Reading

    def read(self):
        """The current state and every reason not to start. Changes nothing."""
        self.db, self.app = self.container('db'), self.container('app')
        now, refusals = datetime.now(timezone.utc), []

        def check(condition, reason):
            if not condition:
                refusals.append(reason)

        self.image_before, self.current = self.db['Config']['Image'], self.version()
        check(self.db['State']['Running'] and self.app['State']['Running'] and self.ready(0), 'running_ready_service_required')
        check(self.current.split('.')[0] == self.target.split('.')[0], 'only_one_major_version')
        check(self.image_before != self.image, 'this_image_runs_already')
        architecture = {'x86_64': 'amd64', 'aarch64': 'arm64'}[self.docker('exec', f'{self.project}-db-1', 'uname', '-m').decode().strip()]
        try:
            image = json.loads(self.docker('image', 'inspect', '--platform', 'linux/' + architecture, self.image))[0]
            check('PG_VERSION=' + self.target in image['Config']['Env'], 'image_version_differs_from_its_tag')
        except UpdateError:
            refusals.append('image_for_this_server_is_not_loaded')
        # The app keeps its own copy of compose.yml since the release of 2026-10-22: both must name the same image.
        self.before, self.after = {}, {}
        for path in dict.fromkeys(self.compose_files(self.db) + self.compose_files(self.app)):
            if path.name == 'compose.yml':
                text = path.read_text()
                changed = replace_image(text, self.image_before, self.image)
                check(changed is not None and not path.is_symlink(), 'compose_file_names_another_image')
                if changed is not None:
                    self.before[path], self.after[path] = text.encode(), changed.encode()
        check(self.compose_files(self.db)[0] in self.before, 'database_compose_file_required')

        def opened_again(mount):
            """The new container opens the file that lies there now, not the one the running database has read."""
            source = Path(mount['Source'].removeprefix('/host_mnt'))
            return source.is_file() and source.stat().st_mode & 0o004 and source.read_bytes() == self.docker('exec', f'{self.project}-db-1', 'cat', mount['Destination'])
        check(all(opened_again(mount) for mount in self.db['Mounts'] if mount['Type'] == 'bind') and self.psql(
            'select (select count(*) from pg_file_settings where error is not null) + (select count(*) from pg_hba_file_rules where error is not null)') == '0',
              'database_settings_files_changed')
        self.network = self.read_network()
        names = {value['Name'] for value in self.network['Containers'].values()}
        check(names <= {f'{self.project}-db-1', f'{self.project}-app-1'}, 'another_container_uses_the_database')
        check(set(self.psql('select datname from pg_database where not datistemplate').split()) == {'postgres', 'sikkerheit'}, 'release_rehearsal_database_present')
        jobs = int(self.psql("select count(*) from job where state = 'running'"))
        check(jobs == 0, 'job_is_running')
        status = json.loads((self.root / 'backups/status.json').read_text())
        check(status.get('state') == 'verified' and now - datetime.fromisoformat(status['at']) <= BACKUP_MAX_AGE, 'verified_backup_of_the_last_hour_required')
        kilobytes = int(self.docker('exec', f'{self.project}-db-1', 'du', '-sk', '/var/lib/postgresql/data').split()[0])
        free = shutil.disk_usage(self.work.parent if self.work else self.root).free
        check(free >= 3 * kilobytes * 1024 + 2 * 1024 ** 3, 'not_enough_disk_space')
        if not self.any_time and busy(now):
            refusals.append(busy(now))
        return {'at': now.isoformat(), 'from': self.current, 'to': self.target, 'refusals': refusals, 'databaseContainer': self.db['Id'][:12],
                'appContainer': self.app['Id'][:12], 'composeFiles': [str(path) for path in self.after], 'volumeMegabytes': kilobytes // 1024,
                'freeGigabytes': free // 1024 ** 3, 'runningJobs': jobs, 'backupAt': status.get('at')}

    def preview(self):
        """Ask Compose itself, without changing anything: the current files describe the running container, so the way back
        gives the same one, and the new file replaces the database container only."""
        files = self.compose_files(self.db)

        def states(names, data=None):
            answer = self.compose(names, '--dry-run', data=data)
            lines = [line.strip() for line in (answer.stdout + answer.stderr).decode().splitlines() if line.strip()]
            own = [re.fullmatch(r'(?:DRY-RUN MODE -\s+)?Container (?:[0-9a-f]{12}_)?' + re.escape(self.project) + r'-db-1\s+(\w+)', line) for line in lines]
            need(all(own), 'compose_would_change_more_than_the_database')
            return [match.group(1) for match in own]
        need(states(files) == ['Running'], 'compose_files_differ_from_the_running_database')
        changes = states(['-', *files[1:]], self.after[files[0]])
        need({'Recreate', 'Recreated'} & set(changes), 'compose_would_not_replace_the_database')
        return changes

    def plan(self):
        """What `apply` would meet. Compose is asked as soon as it can answer, so that a surprise shows before the backup."""
        report = self.read()
        if 'image_for_this_server_is_not_loaded' not in report['refusals'] and self.compose_files(self.db)[0] in self.after:
            try:
                report['preview'] = self.preview()
            except UpdateError as error:
                report['refusals'].append(str(error))
        return report

    # --- Changing

    def step(self, name):
        self.steps.append({'step': name, 'seconds': round(time.monotonic() - self.started, 1)})
        # Neither a full disk nor a lost connection of the operator may stop the work halfway.
        with suppress(OSError):
            write(self.work / 'state.json', (json.dumps({'from': self.current, 'to': self.target, 'steps': self.steps, 'coldCopy': self.copy,
                'originalComposeFiles': {f'compose-{n}.yml': str(path) for n, path in enumerate(self.before, 1)}}, indent=2) + '\n').encode())
        with suppress(OSError):
            print(name, file=sys.stderr, flush=True)
        need(self.stop is None, f'stopped_by_signal_{self.stop}')

    def accept_stop_requests(self):
        """A stop request waits for the end of the current step, so no Docker command is left half done."""
        def remember(signum, _frame):
            self.stop = int(signum)
        for request in STOP_REQUESTS:
            signal.signal(request, remember)

    def ignore_stop_requests(self):
        for request in STOP_REQUESTS:
            signal.signal(request, signal.SIG_IGN)
        self.stop = None

    def helper(self, *command, entrypoint, stdout=subprocess.PIPE):
        """Read the stopped volume with the image it was written by."""
        volume = next(m['Name'] for m in self.db['Mounts'] if m['Destination'] == '/var/lib/postgresql/data')
        return self.docker('run', '--rm', '--pull', 'never', '--network', 'none', '--log-driver', 'none', '--user', '0:0', '--entrypoint', entrypoint,
                           '--mount', f'type=volume,src={volume},dst=/source,readonly', self.image_before, *command, stdout=stdout, timeout=600)

    def cold_copy(self):
        need(b'shut down\n' in re.sub(rb' +', b' ', self.helper('/source', entrypoint='pg_controldata')), 'database_was_not_stopped_cleanly')
        path = self.work / 'database-volume.tar'
        try:
            with path.open('xb') as output:
                os.fchmod(output.fileno(), 0o600)
                self.helper('-C', '/source', '-cf', '-', '.', entrypoint='tar', stdout=output)
            need(path.stat().st_size > 1024 ** 2, 'empty_cold_copy')
        except BaseException:
            path.unlink(missing_ok=True)  # Half a copy must not look like a copy, nor keep the disk full.
            raise
        with path.open('rb') as data:
            return {'file': str(path), 'bytes': path.stat().st_size, 'sha256': hashlib.file_digest(data, 'sha256').hexdigest()}

    def switch(self, files, image, version, rows, rights, returning=False):
        """The stopped or failed database container is created again from these compose files and compared."""
        for path, data in files.items():
            if path.read_bytes() != data:
                write(path, data, like=path.stat())
        self.compose(self.compose_files(self.db))
        self.healthy()
        created = self.container('db')
        need(created['Config']['Image'] == image and self.version() == version, 'another_version_started')
        before, now = {'network': self.network['Id'], **shape(self.db)}, {'network': self.read_network()['Id'], **shape(created)}
        differences = json.dumps({key: [before[key], now[key]] for key in before if before[key] != now[key]}, indent=2).encode()
        if returning and differences != b'{}':
            # Somebody changed the container by hand, past its files. That must not keep the service down.
            with suppress(OSError):
                write(self.work / 'settings.json', differences)
            self.step('previous_database_has_other_settings')
        else:
            need(differences == b'{}', 'container_settings_differ', differences)
        need(self.rights() == rights, 'database_rights_or_schema_differ')
        need(rows is None or self.rows() == rows, 'database_rows_differ')
        return created['Id'][:12]

    def start_app(self):
        self.docker('start', self.app['Id'])
        need(self.ready(180), 'app_is_not_ready')
        need(self.container('app')['Id'] == self.app['Id'], 'app_container_was_replaced')
        insecure = self.psql("select count(*) filter (where s.ssl is not true) || '/' || count(*) from pg_stat_activity a "
                             "left join pg_stat_ssl s using (pid) where a.usename = 'sikkerheit_app'")
        need(insecure.startswith('0/') and insecure != '0/0', 'app_connection_without_tls')

    def apply(self):
        with lock(self.root):
            report = self.plan()
            need(not report['refusals'], ','.join(report['refusals']))
            self.work.mkdir(mode=0o700)
            for number, data in enumerate(self.before.values(), 1):
                write(self.work / f'compose-{number}.yml', data)
            self.step('started')
            stopped = time.monotonic()
            rows = rights = None
            try:
                self.docker('stop', self.app['Id'], timeout=90)
                self.step('app_stopped')
                rows, rights = self.rows(), self.rights()
                self.step('rows_recorded')
                self.docker('stop', '-t', '120', self.db['Id'], timeout=150)
                report['coldCopy'] = self.copy = self.cold_copy()
                self.step('cold_copy_kept')
                report['newDatabaseContainer'] = self.switch(self.after, self.image, self.target, rows, rights)
                self.step('database_updated')
                self.start_app()
            except BaseException as error:
                self.give_back(rows, rights, error)
                raise
            self.ignore_stop_requests()  # Too late: the new version already works.
            report['downtimeSeconds'] = round(time.monotonic() - stopped, 1)
            self.step('service_ready')
            report.update(tables=len(rows), rowsSha256=hashlib.sha256('\n'.join(rows).encode()).hexdigest(), state='updated')
            write(self.work / 'result.json', (json.dumps(report, indent=2) + '\n').encode())
            return report

    def again(self, action):
        """One failed Docker call on the way back must not leave the service stopped: every step there can be done twice."""
        try:
            return action()
        except Exception as error:
            self.step('once_more_after_' + cause(error))
            time.sleep(5)
            return action()

    def give_back(self, rows, rights, error):
        """Return the previous image. The app starts only when the rows are the ones recorded before the failure."""
        self.ignore_stop_requests()  # A second one must not interrupt the way back.
        self.step('returning_after_' + cause(error))
        # The failed container disappears on the way back: keep what it said, privately.
        said = b'unavailable\n'
        with suppress(UpdateError):
            log = run(['docker', 'logs', '--tail', '100', f'{self.project}-db-1'], timeout=30)
            said = log.stdout + log.stderr
        with suppress(OSError):
            write(self.work / 'failure.txt', getattr(error, 'detail', b'') + b'\n--- database log\n' + said)
        if rights is None:  # The database was not touched yet.
            self.again(self.start_app)
            self.step('service_ready_on_previous_version')
            return
        if self.again(lambda: self.container('app'))['State']['Running']:  # It worked with the new version for a moment: new rows are legitimate.
            self.again(lambda: self.docker('stop', self.app['Id'], timeout=90))
            rows = None
            with suppress(UpdateError):
                rows = self.again(self.rows)
        with suppress(UpdateError):  # Compose alone would give the database ten seconds to close its files.
            self.docker('stop', '-t', '120', f'{self.project}-db-1', timeout=150)
        self.again(lambda: self.switch(self.before, self.image_before, self.current, rows, rights, returning=True))
        self.step('previous_database_works')
        need(rows is not None, 'rows_written_by_the_new_version_not_compared_app_left_stopped')
        self.again(self.start_app)
        self.step('service_ready_on_previous_version')


@contextmanager
def lock(root):
    """The lock of the backup, the watch and the releases. Whoever holds it goes first."""
    with (root / '.maintenance.lock').open('a') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise UpdateError('maintenance_in_progress') from None
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('operation', choices=('plan', 'apply'))
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--image', required=True, help='postgres:17.N-alpineX.Y@sha256:… from infra/vps/compose.yml')
    parser.add_argument('--work', type=Path, help='new private directory for the cold copy and the original compose files')
    parser.add_argument('--any-time', action='store_true', help='only for a local rehearsal')
    args = parser.parse_args()
    os.umask(0o077)
    update = Update(args.root, args.project, args.image, args.work, args.any_time)
    if args.operation == 'plan':
        print(json.dumps(update.plan(), indent=2))
        return
    need(args.work and args.work.parent.is_dir() and not args.work.exists(), 'new_work_directory_required')
    # A lost SSH connection must not stop the update halfway; an explicit stop returns the previous image.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    update.accept_stop_requests()
    print(json.dumps(update.apply(), indent=2))


if __name__ == '__main__':
    try:
        main()
    except UpdateError as error:
        print('Database update stopped: ' + str(error), file=sys.stderr)
        sys.exit(1)
