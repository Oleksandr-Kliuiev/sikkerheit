"""Read-only preservation evidence for the static portal update; only the company and owned Linux lab data."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess

ROOT = Path('/srv/sikkerheit-test')
OPERATOR = Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation')
APP = 'sikkerheit-test-app-1'
DB = 'sikkerheit-test-db-1'
OLD = 'sha256:28ae7de6f87a165103ed3b8f268e270cfa58a806ae87f0763a0a5a2f02fdfdbe'
COMPANY = '01a16311-1796-750c-907d-f878392c5bb2'
LINUX = '01a16fdc-0319-7260-9742-d15260d4cfb5'
CUTOFF = '2026-11-05T08:30:00+00:00'
TIMER = 'sikkerheit-company-m365-observation-end.timer'
HERE = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def hash_value(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def run(args, timeout=90):
    result = subprocess.run(args, capture_output=True, timeout=timeout)
    if result.returncode:
        path = HERE / ('error-' + str(__import__('time').time_ns()) + '.private')
        path.write_bytes(result.stdout + result.stderr)
        raise RuntimeError('Command failed: ' + args[0] + '; private evidence: ' + path.name)
    return result.stdout


def query(sql):
    text = "begin isolation level repeatable read read only;set local statement_timeout='20s';" + sql + ';rollback;'
    return json.loads(run(['docker', 'exec', DB, 'psql', '-X', '-qAt', '-U', 'postgres', '-d', 'sikkerheit',
                          '-v', 'ON_ERROR_STOP=1', '-c', text]))


def inspect():
    return json.loads(run(['docker', 'inspect', APP]))[0]


def ready():
    connection = http.client.HTTPConnection('127.0.0.1', 18080, timeout=10)
    try:
        connection.request('GET', '/ready', headers={'Host': 'sikkerheit.vardahei.tech'})
        reply = connection.getresponse()
        reply.read()
        if reply.status != 200:
            raise RuntimeError('Application is not ready')
    finally:
        connection.close()


def command(app):
    labels = app['Config']['Labels']
    if labels['com.docker.compose.project'] != 'sikkerheit-test':
        raise RuntimeError('Unexpected compose project')
    result = ['docker', 'compose', '--env-file', labels['com.docker.compose.project.environment_file'],
              '--project-name', 'sikkerheit-test']
    for name in labels['com.docker.compose.project.config_files'].split(','):
        result.extend(['--file', name])
    return result


def timer():
    return run(['systemctl', 'show', TIMER, '--property=ActiveState,NextElapseUSecRealtime']).decode()


def scoped_rows():
    # No audit/session/job rows: a portal read or normal scheduler tick may append them during the check.
    tables = ['policy_revision', 'tenant_connection', 'collection_run', 'subject', 'observation', 'assessment',
              'finding', 'finding_event', 'risk_decision', 'report', 'device', 'scan_batch', 'scan_request', 'enrollment_key']
    selects = []
    for table in ['organization', *tables]:
        column = 'id' if table == 'organization' else 'organization_id'
        for label, org in [('company', COMPANY), ('linux', LINUX)]:
            selects.append("select '" + label + '/' + table + "' as name,count(*) as count,"
                           "md5(coalesce(string_agg(row_to_json(t)::text,'' order by row_to_json(t)::text),'')) as hash"
                           ' from (select * from public.' + table + ' where ' + column + "='" + org + "') t")
    return query("select json_object_agg(name,json_build_object('count',count,'hash',hash)) from ("
                 + ' union all '.join(selects) + ') x')


def network_state():
    ids = run(['docker', 'network', 'ls', '-q']).decode().split()
    networks = json.loads(run(['docker', 'network', 'inspect', *ids]))
    for network in networks:
        network['Containers'] = {key: value for key, value in network.get('Containers', {}).items()
                                 if value['Name'] != APP}
    return sorted(networks, key=lambda value: value['Id'])


def snapshot():
    app = inspect()
    env = dict(value.split('=', 1) for value in app['Config']['Env'] if '=' in value)
    ids = run(['docker', 'ps', '-aq']).decode().split()
    containers = json.loads(run(['docker', 'inspect', *ids]))
    paths = [Path('/etc/atlas-edge/Caddyfile'), ROOT / 'config/appsettings.vps.json']
    for name in ['certificates', 'runtime-secrets', 'db-secrets', 'restore-credentials', 'maintenance-secrets', 'keyring']:
        paths.extend(path for path in (ROOT / name).rglob('*') if path.is_file())
    for item in Path('/etc/systemd/system').glob('sikkerheit-company-pilot-*'):
        paths.extend([item] if item.is_file() else (path for path in item.rglob('*') if path.is_file()))
    context = json.loads((OPERATOR / 'context.json').read_text())
    return {
        'image': app['Image'], 'appId': app['Id'], 'appStart': app['State']['StartedAt'], 'restarts': app['RestartCount'],
        'environmentHash': hash_value(sorted(app['Config']['Env'])),
        'jobs': env.get('Jobs__Enabled'), 'scheduler': env.get('Jobs__SchedulerEnabled'),
        'migrate': env.get('Database__MigrateOnStart'),
        'mounts': sorted([value['Source'], value['Destination'], value['RW']] for value in app['Mounts']),
        'neighbors': {value['Name']: {'id': value['Id'], 'image': value['Image'], 'start': value['State']['StartedAt'],
                                    'status': value['State']['Status']} for value in containers if value['Name'] != '/' + APP},
        'networks': network_state(),
        'protectedFiles': {str(path): {'sha256': sha(path), 'mode': path.stat().st_mode & 0o777,
                                     'uid': path.stat().st_uid, 'gid': path.stat().st_gid} for path in paths},
        'migrations': query("select json_agg(json_build_object('name',name,'sha256',sha256) order by name) from schema_migrations"),
        'scopedRows': scoped_rows(), 'cutoff': context['stopAt'], 'timer': timer(),
        'backup': json.loads((ROOT / 'backups/status.json').read_text()),
        'runningJobs': query("select count(*) from job where state='running'"),
    }


def validate_baseline(value):
    if value['image'] != OLD or value['jobs'] != 'true' or value['scheduler'] != 'true' or value['migrate'] != 'false':
        raise RuntimeError('Unexpected app baseline')
    if len(value['migrations']) != 10 or value['migrations'][-1]['name'] != '0010_portal_overview.sql':
        raise RuntimeError('Unexpected migration baseline')
    if value['cutoff'] != CUTOFF or 'ActiveState=active' not in value['timer']:
        raise RuntimeError('Unexpected pilot cutoff')
    if value['backup'].get('state') != 'verified' or not value['backup'].get('snapshotId'):
        raise RuntimeError('Verified offsite snapshot required')
    if value['runningJobs']:
        raise RuntimeError('Running jobs; wait without interrupting them')


def preserve(before, after):
    for key in ['environmentHash', 'jobs', 'scheduler', 'migrate', 'mounts', 'neighbors', 'networks',
                'protectedFiles', 'migrations', 'scopedRows', 'cutoff', 'timer']:
        if before[key] != after[key]:
            raise RuntimeError('Preservation failed: ' + key)


def write_existing(path, data):
    # Preserve ownership/mode and replace atomically. Never follow an unexpected symlink.
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('Expected existing regular operator file')
    metadata = path.stat()
    temporary = path.with_name(path.name + '.portal-ux.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, metadata.st_mode & 0o777)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
            os.fchown(output.fileno(), metadata.st_uid, metadata.st_gid)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
