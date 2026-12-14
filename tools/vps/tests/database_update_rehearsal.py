#!/usr/bin/env python3
"""Local rehearsal of database_update.py on an invented copy of the VPS (Docker Desktop, nothing is downloaded).

The compose files, the service image, its migrations and `/ready` are the real ones; customers and rows are synthetic.
The database goes to the image of infra/vps/compose.yml and back, then the update is broken on purpose in seven ways.
After every case the version, files, service and rows are checked without the help of the tool; after every successful
update also TLS, FORCE RLS, the backup dump with its restore, the watch query and all indexes.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import backup
import database_update as tool
import service_health

SOURCE = HERE.parents[2] / 'infra/vps'
FILES = ('compose.yml', 'compose.hostinger-test.yml', 'postgres.conf', 'pg_hba.conf', 'init-db.sql')
OVERLAY = """services:
  app:
    networks: {{outbound: {{ipv4_address: {base}.3}}}}
    environment: {{SSL_CERT_FILE: /run/lab/cert.pem}}
    volumes: ["{work}/journal/cert.pem:/run/lab/cert.pem:ro"]
networks:
  outbound: {{ipam: {{config: !override [{{subnet: {base}.0/24, gateway: {base}.1, ip_range: {base}.128/25}}]}}}}
"""
SEED = """
insert into organization (id, name, timezone, report_language, status, created_at)
  select gen_random_uuid(), 'Syntetisk kunde ' || n, 'Europe/Oslo', 'nb', 'active', now() from generate_series(1, 3) n;
insert into subject (organization_id, id, type, key, display_name, first_seen_at, last_seen_at)
  select o.id, gen_random_uuid(), 'user', k || '-' || md5(k::text), 'Ærlig Østby-Åsen ' || k, now(), now() from organization o, generate_series(1, 3000) k;
insert into audit_event (organization_id, id, occurred_at, actor_type, action, target_type, target_id, outcome, correlation_id, details)
  select o.id, gen_random_uuid(), now() - n * interval '1 minute', 'system', 'rehearsal', 'organization', o.id, 'success', n,
         jsonb_build_object('padding', repeat(md5(o.id::text || n), 8)) from organization o, generate_series(1, 40000) n;
"""
WRITES = """
insert into audit_event select (jsonb_populate_record(e, jsonb_build_object('id', gen_random_uuid(), 'action', 'later'))).* from audit_event e limit 5000;
update subject set display_name = display_name || ' (2)' where key < '2';
delete from audit_event where correlation_id::int > 39000;
vacuum (analyze) audit_event;
reindex table subject;
checkpoint;
"""
# A docker command whose first `compose up` with the previous image, so the way back, dies in the middle together with Compose.
DYING = """#!/bin/sh
case " $* " in
  *" --dry-run "*) ;;
  *" up "*) if grep -q 'image: {previous}$' '{compose}' && mkdir '{used}' 2>/dev/null; then '{docker}' "$@" & sleep 0.7; kill -9 0; fi ;;
esac
exec '{docker}' "$@"
"""
INDEXES = """begin; create extension amcheck;
select count(*) from (select bt_index_parent_check(i.indexrelid, true) from pg_index i join pg_class c on c.oid = i.indexrelid
  where c.relnamespace = 'public'::regnamespace) checked; rollback;"""


def need(condition, reason):
    if not condition:
        raise SystemExit('rehearsal_failed: ' + reason)


def free_port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


class Rehearsal:
    def __init__(self, args):
        self.app_image, self.previous, self.work = args.app_image, args.previous, args.work.resolve()
        self.target = next(line.split('image: ')[1] for line in (SOURCE / 'compose.yml').read_text().splitlines() if 'image: postgres:' in line)
        self.project, self.root = 'sikkerheit-dbupdate-' + secrets.token_hex(3), self.work / 'root'
        self.http, self.journal_port, self.journal = free_port(), free_port(), None
        self.environment = {**os.environ, 'DOCKER_CONTEXT': 'desktop-linux', 'DOCKER_DEFAULT_PLATFORM': args.platform, 'SIKKERHEIT_ROOT': str(self.root),
                            'SIKKERHEIT_PROJECT': self.project, 'SIKKERHEIT_HTTP_PORT': str(self.http), 'SIKKERHEIT_IMAGE': self.app_image}
        os.environ.update(self.environment)  # backup.Operations reads it too.
        self.database, self.app = self.project + '-db-1', self.project + '-app-1'
        self.broken, self.process, self.cases = None, None, []
        for image in (self.app_image, self.previous, self.target):
            need(self.docker('image', 'inspect', '--platform', args.platform, image, check=False).returncode == 0, 'load_this_image_first ' + image)
        need('sikkerheit-host-runtime-' not in self.docker('ps', '--format', '{{.Names}}').stdout, 'the_image_check_of_a_release_is_running')

    def run(self, command, data=None, check=True, timeout=600):
        result = subprocess.run([str(part) for part in command], input=data, text=True, capture_output=True, env=self.environment, timeout=timeout)
        need(not check or result.returncode == 0, ' '.join(str(part) for part in command[:6]) + '\n' + result.stderr[-2000:])
        return result

    def docker(self, *args, **options):
        return self.run(['docker', *args], **options)

    def compose(self, *args, app=False, check=True):
        files = [self.work / ('server/release' if app else 'server/current') / name for name in FILES[:2]] + ([self.work / 'overlay.yml'] if app else [])
        return self.docker('compose', '--project-name', self.project, *(part for path in files for part in ('--file', path)), *args, check=check)

    def sql(self, text, database='sikkerheit'):
        return self.docker('exec', '-i', self.database, 'psql', '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', database, data=text).stdout.strip()

    def wait(self, condition, seconds, reason):
        until = time.monotonic() + seconds
        while not condition():
            need(time.monotonic() < until, reason)
            time.sleep(.2)

    def healthy(self):
        return self.docker('inspect', '-f', '{{.State.Health.Status}}', self.database, check=False).stdout.strip() == 'healthy'

    def ready(self):
        request = urllib.request.Request(f'http://127.0.0.1:{self.http}/ready', headers={'Host': 'portal.example.invalid'})
        try:
            with urllib.request.urlopen(request, timeout=5) as answer:
                return answer.status == 200
        except (urllib.error.URLError, OSError):
            return False

    # --- The invented server

    def start_journal(self):
        folder = self.work / 'journal'
        self.journal = subprocess.Popen([sys.executable, '-I', str(HERE / 'fake_journal.py'), '--certificate', str(folder / 'cert.pem'), '--private-key',
                                         str(folder / 'key.pem'), '--state', str(folder / 'state'), '--port', str(self.journal_port)], stderr=subprocess.DEVNULL)

    def stop_journal(self):
        self.journal.terminate()
        self.journal.wait()

    def install(self):
        self.work.mkdir(mode=0o700)
        for place in ('server/current', 'server/release'):
            (self.work / place).mkdir(parents=True)
            for name in FILES:
                text = (SOURCE / name).read_text()
                (self.work / place / name).write_text(tool.replace_image(text, self.target, self.previous) if name == 'compose.yml' else text)
        (self.work / 'journal').mkdir()
        self.run(['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=host.docker.internal', '-addext',
                  'subjectAltName=DNS:host.docker.internal', '-keyout', self.work / 'journal/key.pem', '-out', self.work / 'journal/cert.pem'])
        self.docker('run', '--rm', '--pull', 'never', '--network', 'none', '--user', '0:0', '--mount', f'type=bind,src={self.work},dst=/srv',
                    '--entrypoint', 'dotnet', self.app_image, 'Sikkerheit.Host.dll', 'vps-init', '/srv/root')
        networks = json.loads(self.docker('network', 'inspect', *self.docker('network', 'ls', '-q').stdout.split()).stdout)
        used = [ipaddress.ip_network(entry['Subnet']) for network in networks for entry in network['IPAM']['Config'] or [] if ':' not in entry.get('Subnet', ':')]
        subnet = next(free for free in ipaddress.ip_network('172.29.0.0/16').subnets(new_prefix=24) if not any(free.overlaps(taken) for taken in used))
        base = str(subnet.network_address).rsplit('.', 1)[0]
        (self.work / 'overlay.yml').write_text(OVERLAY.format(base=base, work=self.work))
        path = self.root / 'config/appsettings.vps.json'
        settings, identity = json.loads(path.read_text()), '00000000-0000-4000-8000-0000000000'
        settings['Hosting'].update(AllowSoftwareKeys=True, KnownProxies=[base + '.1'])
        settings['Auth']['Entra'].update(TenantId=identity + '01', ClientId=identity + '02')
        settings['M365'].update(ClientId=identity + '03', CompanyTenantId=identity + '04')
        settings['SecurityLog']['S3'] = {'Endpoint': f'https://host.docker.internal:{self.journal_port}/', 'Region': 'eu-north-1', 'Bucket': 'rehearsal'}
        settings['Jobs']['Enabled'] = False
        path.write_text(json.dumps(settings))
        (self.root / 'runtime-secrets/SecurityLog__S3__AccessKey').write_text('sikkerheit-local-test')
        (self.root / 'runtime-secrets/SecurityLog__S3__SecretKey').write_text('sikkerheit-local-test-secret')
        self.start_journal()
        self.compose('up', '--detach', '--pull', 'never', 'db')
        self.wait(self.healthy, 180, 'the_database_did_not_start')
        self.compose('--profile', 'maintenance', 'run', '--rm', '--no-deps', '--pull', 'never', 'migrate', app=True)
        self.sql(SEED)
        self.compose('up', '--detach', '--no-deps', '--pull', 'never', 'app', app=True)
        self.wait(self.ready, 240, 'the_service_did_not_become_ready')

    def remove(self):
        if self.process and self.process.poll() is None:  # A failed case: the tool must not work on what is removed here.
            self.process.terminate()
            self.process.wait(timeout=900)
        if self.journal:
            self.stop_journal()
        self.compose('down', '--volumes', '--timeout', '10', check=False)
        if self.broken:
            self.docker('image', 'rm', self.broken, check=False)
        label = 'label=com.docker.compose.project=' + self.project
        left = [self.docker(*command, '--filter', label, '-q').stdout for command in (('ps', '-a'), ('volume', 'ls'), ('network', 'ls'))]
        for path in self.work.glob('*/database-volume.tar'):
            path.unlink()
        need(not any(left), 'containers_volumes_or_networks_are_left')

    # --- Checks that do not use the tool

    def rows(self):
        """A plain dump without its comments, which name the server version."""
        dump = self.docker('exec', self.database, 'pg_dump', '-U', 'postgres', '-d', 'sikkerheit').stdout
        lines = [line for line in dump.splitlines() if not line.startswith(('--', '\\restrict', '\\unrestrict'))]
        return hashlib.sha256('\n'.join(lines).encode()).hexdigest()

    def state(self, image, rows):
        need(self.docker('inspect', '-f', '{{.Config.Image}}', self.database).stdout.strip() == image, 'another_image_runs')
        need(self.sql('show server_version') == image.split(':')[1].split('-')[0], 'another_version_answers')
        need(all((self.work / place / 'compose.yml').read_text().count('image: ' + image + '\n') == 2 for place in ('server/current', 'server/release')),
             'compose_files_name_another_image')
        self.wait(self.ready, 60, 'the_service_is_not_ready')
        need(self.rows() == rows, 'the_rows_differ')

    def client(self, role, options, sql='select 1', host='db', ca=None):
        password = (self.root / f'db-secrets/{role}-password').read_text().strip()
        user, database = ('postgres', 'postgres') if role == 'admin' else ('sikkerheit_' + role, 'sikkerheit')
        return self.docker('run', '--rm', '--pull', 'never', '--network', self.project + '_database', '--env', 'PGPASSWORD=' + password, '--mount',
                           f"type=bind,src={ca or self.root / 'certificates/postgres-ca.crt'},dst=/ca.crt,readonly", '--entrypoint', 'psql', self.target,
                           '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', f'host={host} dbname={database} user={user} {options}', '-c', sql, check=False)

    def guards(self):
        verified = 'sslmode=verify-full sslrootcert=/ca.crt'
        for role in ('app', 'owner'):
            answer = self.client(role, verified, 'select ssl from pg_stat_ssl where pid = pg_backend_pid()')
            need(answer.stdout.strip() == 't', 'verified_tls_failed_for_' + role)
        for reason, answer in (('without_tls', self.client('app', 'sslmode=disable')), ('administrator_over_the_network', self.client('admin', verified)),
                               ('another_certificate_authority', self.client('app', verified, ca=self.work / 'journal/cert.pem')),
                               ('another_host_name', self.client('app', verified, host=self.database))):
            need(answer.returncode != 0, 'connection_must_be_refused_' + reason)
        need(self.client('app', verified, 'select count(*) from audit_event').stdout.strip() == '0', 'rows_are_visible_without_a_customer')
        need(self.client('app', verified, 'alter table audit_event disable row level security').returncode != 0, 'the_app_may_switch_off_rls')
        for organization in self.sql('select id from organization').split():
            answer = self.client('app', verified, f"begin; select app.set_scope('{organization}'); select count(*) filter (where organization_id = "
                                 f"'{organization}') > 0 and count(*) filter (where organization_id <> '{organization}') = 0 from audit_event; rollback")
            need(answer.stdout.split()[-1:] == ['t'], 'customer_isolation_failed')
        operations = backup.Operations(str(self.root), self.project, require_backup_credentials=False, load_repository_credentials=False)
        backup.COMPOSE = self.work / 'server/current/compose.yml'
        service_health.read(operations)
        with (self.work / 'backup.dump').open('wb') as output:
            operations.compose('exec', '-T', 'db', 'pg_dump', '-U', 'postgres', '-d', 'sikkerheit', '--format=custom', '--no-owner', stdout=output)
        self.docker('exec', self.database, 'createdb', '-U', 'postgres', '--owner', 'sikkerheit_owner', 'restored')
        self.docker('cp', self.work / 'backup.dump', self.database + ':/tmp/backup.dump')
        self.docker('exec', self.database, 'pg_restore', '-U', 'postgres', '--exit-on-error', '-d', 'restored', '/tmp/backup.dump')
        need(self.sql(tool.ROWS, 'restored') == self.sql(tool.ROWS), 'the_restored_backup_differs')
        self.docker('exec', self.database, 'dropdb', '-U', 'postgres', 'restored')
        need(int(self.sql(INDEXES)) > 50, 'indexes_were_not_checked')

    # --- Cases

    def command(self, operation, image, name):
        (self.root / 'backups/status.json').write_text(json.dumps({'state': 'verified', 'at': datetime.now(timezone.utc).isoformat()}))
        return [str(part) for part in (sys.executable, '-I', HERE.parent / 'database_update.py', operation, '--root', self.root, '--project', self.project,
                                       '--image', image, '--work', self.work / name, '--any-time')]

    def start(self, image, name, **environment):
        with (self.work / (name + '.log')).open('w') as log:
            self.process = subprocess.Popen(self.command('apply', image, name), stdout=log, stderr=subprocess.STDOUT, env={**self.environment, **environment})
        return self.process

    def reached(self, name, step, process):
        def there():
            need(process.poll() is None, f'{name}_ended_before_{step}')
            path = self.work / name / 'state.json'
            return path.exists() and step in path.read_text()
        self.wait(there, 300, f'{name}_did_not_reach_{step}')

    def case(self, name, image, rows, process, expected_exit, *messages):
        code, log = process.wait(timeout=900), (self.work / (name + '.log'))
        need(code == expected_exit and all(message in log.read_text() for message in messages), f'{name}_ended_in_another_way, see {log}')
        self.state(image, rows)
        steps = json.loads((self.work / name / 'state.json').read_text())['steps']
        self.cases.append({'case': name, 'runs': image.split('@')[0], 'steps': steps})
        print(f"{name}: OK, {image.split(':')[1].split('-')[0]} works, {steps[-1]['seconds']} s", flush=True)

    def by_hand(self, name, *, cold_copy=False):
        """The manual way of docs/dev/vps-database-update.md, for a process that died."""
        work, data = self.work / name, self.project + '_database'
        state = json.loads((work / 'state.json').read_text())
        if cold_copy:
            with (work / 'database-volume.tar').open('rb') as copy:
                need(hashlib.file_digest(copy, 'sha256').hexdigest() == state['coldCopy']['sha256'], 'the_cold_copy_is_not_the_recorded_one')
            self.docker('stop', self.app, self.database)
            self.docker('run', '--rm', '--pull', 'never', '--network', 'none', '--user', '0:0', '--entrypoint', 'sh', '--mount', f'type=volume,src={data},dst=/data',
                        '--mount', f'type=bind,src={work},dst=/copy,readonly', self.previous, '-euc',
                        'find /data -mindepth 1 -delete; tar -C /data -xpf /copy/database-volume.tar')
        for saved, original in state['originalComposeFiles'].items():
            Path(original).write_text((work / saved).read_text())
        self.compose('up', '--detach', '--no-deps', '--pull', 'never', '--wait', 'db')
        self.docker('start', self.app)

    def cases_in_order(self):
        rows = self.rows()
        plan = json.loads(self.run(self.command('plan', self.target, 'update')).stdout)
        need(plan['refusals'] == [] and 'Recreate' in plan['preview'], 'the_plan_refuses ' + json.dumps(plan['refusals']))
        self.state(self.previous, rows)
        self.case('update', self.target, rows, self.start(self.target, 'update'), 0)
        self.guards()
        self.sql(WRITES)
        rows = self.rows()
        self.case('back-after-new-rows', self.previous, rows, self.start(self.previous, 'back-after-new-rows'), 0)
        self.guards()
        self.broken_updates(rows)
        self.case('update-again', self.target, rows, self.start(self.target, 'update-again'), 0)
        self.guards()

    def broken_updates(self, rows):
        """Every one of them must end on the previous version with the same rows."""
        cid = self.docker('create', '--pull', 'never', self.previous).stdout.strip()
        self.broken = 'postgres:17.99-alpine3.24'
        digest = self.docker('commit', '--change', 'ENV PG_VERSION=17.99', '--change', 'ENTRYPOINT ["/bin/false"]', cid, self.broken).stdout.strip()
        self.docker('rm', cid)
        self.case('image-that-never-starts', self.previous, rows, self.start(f'{self.broken}@{digest}', 'image-that-never-starts'), 1, 'did_not_become_healthy')

        (self.work / 'bin').mkdir()
        dying = self.work / 'bin/docker'
        dying.write_text(DYING.format(previous=self.previous, compose=self.work / 'server/current/compose.yml', used=self.work / 'bin/used', docker=shutil.which('docker')))
        dying.chmod(0o700)
        process = self.start(f'{self.broken}@{digest}', 'compose-dies-on-the-way-back', PATH=f'{dying.parent}:{os.environ["PATH"]}')
        self.case('compose-dies-on-the-way-back', self.previous, rows, process, 1, 'did_not_become_healthy', 'once_more_after_command_failed_docker_compose')

        self.docker('update', '--cpus', '1.5', self.database)  # Compose does not see it, and no new container has it.
        self.case('changed-by-hand', self.previous, rows, self.start(self.target, 'changed-by-hand'), 1, 'container_settings_differ', 'previous_database_has_other_settings')

        process = self.start(self.target, 'stop-request')
        self.reached('stop-request', 'rows_recorded', process)
        process.send_signal(signal.SIGTERM)
        self.case('stop-request', self.previous, rows, process, 1, 'stopped_by_signal_15')

        process = self.start(self.target, 'service-not-ready')
        self.reached('service-not-ready', 'rows_recorded', process)
        self.stop_journal()
        self.reached('service-not-ready', 'returning_after_app_is_not_ready', process)
        self.start_journal()
        self.case('service-not-ready', self.previous, rows, process, 1, 'app_is_not_ready')

        process = self.start(self.target, 'killed')
        self.reached('killed', 'cold_copy_kept', process)
        process.kill()
        process.wait()
        time.sleep(5)  # What Docker was already told to do still happens.
        self.by_hand('killed')
        self.case('killed', self.previous, rows, process, -signal.SIGKILL)
        self.sql('delete from audit_event; drop table report cascade')  # Damage that only the cold copy can undo.
        self.by_hand('killed', cold_copy=True)
        self.state(self.previous, rows)
        print('cold-copy: OK', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--app-image', required=True, help='sha256:… of the service release that runs on the VPS')
    parser.add_argument('--previous', required=True, help='postgres:17.N-alpineX.Y@sha256:… that runs on the VPS')
    parser.add_argument('--work', type=Path, required=True, help='new directory for logs and result.json, outside Git')
    parser.add_argument('--platform', default='linux/amd64', help='the platform of the VPS')
    rehearsal = Rehearsal(parser.parse_args())
    try:
        rehearsal.install()
        rehearsal.cases_in_order()
        result = {'passed': True, 'previous': rehearsal.previous, 'target': rehearsal.target, 'service': rehearsal.app_image, 'cases': rehearsal.cases}
        (rehearsal.work / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    finally:
        rehearsal.remove()
    print('Rehearsal passed: ' + str(rehearsal.work / 'result.json'))


if __name__ == '__main__':
    main()
