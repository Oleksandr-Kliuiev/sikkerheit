"""Own local Docker project only; internal DB/app network, AWS-only tunnel, no VPS/M365 connection."""
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import time

from full_restore_material import WORK, ROOT, INSTALL, PROJECT, IMAGE, PG_IMAGE, DOCKER, command, save

COMPOSE = WORK / 'compose.private.json'
MATERIAL = PROJECT + '-material'
DATABASE = PROJECT + '-database'


def docker(*args, phase, data=None, timeout=120, expected=0):
    if args and args[0] == 'run':
        args = ('run', '--label', 'sikkerheit.restore=' + PROJECT, *args[1:])
    return command([DOCKER, *args], phase, data=data, timeout=timeout, expected=expected)


def compose(*args, phase, timeout=120, expected=0):
    return docker('compose', '--project-name', PROJECT, '--file', str(COMPOSE), *args,
                  phase=phase, timeout=timeout, expected=expected)


def subpath(path, target, read_only=True):
    return {'type': 'volume', 'source': 'material', 'target': target, 'read_only': read_only,
            'volume': {'subpath': path, 'nocopy': True}}


def bind(source, target):
    return {'type': 'bind', 'source': str(source), 'target': target, 'read_only': True}


def baseline():
    ids = subprocess.run([DOCKER, 'ps', '--all', '--quiet'], capture_output=True, check=True).stdout.decode().split()
    if not ids:
        return {}
    rows = json.loads(subprocess.run([DOCKER, 'inspect', *ids], capture_output=True, check=True).stdout)
    return {x['Name']: {'id': x['Id'], 'startedAt': x['State']['StartedAt'], 'status': x['State']['Status']}
            for x in rows if (x['Config'].get('Labels') or {}).get('com.docker.compose.project') != PROJECT}


def configure():
    endpoint = json.loads(docker('context', 'inspect', '--format', '{{json .Endpoints.docker.Host}}', phase='local-context').stdout)
    if not endpoint.startswith('unix://') or os.environ.get('DOCKER_HOST', 'unix://').startswith(('ssh:', 'tcp:')):
        raise ValueError('local_unix_docker_only')
    save('local-containers-before', baseline())
    for image, name in [(IMAGE, 'app'), (PG_IMAGE, 'postgres')]:
        value = json.loads(docker('image', 'inspect', image, phase='image-' + name).stdout)[0]
        if value['Id'] != image:
            raise ValueError('image_changed')
    for volume in [MATERIAL, DATABASE]:
        present = subprocess.run([DOCKER, 'volume', 'inspect', volume], capture_output=True)
        if present.returncode == 0:
            raise ValueError('existing_lab_volume_refused')
        docker('volume', 'create', '--label', 'sikkerheit.restore=' + PROJECT, volume, phase='create-' + volume)
    for name in ['postgres.conf', 'pg_hba.conf', 'init-db.sql']:
        source = ROOT / '.dev/company-m365-ui-fix-20261022/source/infra/vps' / name
        (WORK / name).write_bytes(source.read_bytes()); (WORK / name).chmod(0o444)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
    env = {'Hosting__Profile': 'Vps', 'SIKKERHEIT_VPS_CONFIG': '/etc/sikkerheit/appsettings.vps.json',
           'ASPNETCORE_ENVIRONMENT': 'Production', 'DOTNET_EnableDiagnostics': '0',
           'Jobs__Enabled': 'false', 'Jobs__SchedulerEnabled': 'false', 'Database__MigrateOnStart': 'false',
           'HTTPS_PROXY': 'http://egress:3128', 'HTTP_PROXY': 'http://egress:3128', 'NO_PROXY': 'db,localhost,127.0.0.1',
           'ASPNETCORE_URLS': 'http://0.0.0.0:8080', 'M365__ApplicationGovernanceEnabled': 'false',
           'M365__IntuneEnabled': 'false', 'M365__DefenderEndpointEnabled': 'false', 'M365__SecureScoreEnabled': 'false',
           'Assurance__Enabled': 'false', 'AteraTickets__Enabled': 'false', 'Teams__WebhookUrl': ''}
    mounts = [subpath('config', '/etc/sikkerheit'), subpath('runtime-secrets', '/run/sikkerheit-secrets'),
              subpath('certificates', '/run/sikkerheit-certs'), subpath('dataprotection', '/var/lib/sikkerheit/keys', False),
              subpath('files', '/var/lib/sikkerheit/files', False)]
    base = {'image': IMAGE, 'pull_policy': 'never', 'platform': 'linux/amd64', 'user': '1654:1654',
            'read_only': True, 'cap_drop': ['ALL'], 'security_opt': ['no-new-privileges:true'],
            'ulimits': {'core': {'soft': 0, 'hard': 0}}, 'mem_limit': '1g', 'cpus': 1,
            'tmpfs': ['/tmp:rw,noexec,nosuid,size=64m,mode=1777'], 'networks': ['isolated'],
            'environment': env, 'volumes': mounts, 'restart': 'no',
            'logging': {'driver': 'none'}}
    replay = {**base, 'environment': {**env, 'Secrets__RestoreDirectory': '/run/sikkerheit-restore'},
              'volumes': [*mounts, subpath('restore-credentials', '/run/sikkerheit-restore')]}
    probe = {**base, 'entrypoint': ['dotnet', 'exec', '--depsfile', '/app/Sikkerheit.Host.deps.json',
             '--runtimeconfig', '/app/Sikkerheit.Host.runtimeconfig.json', '/app/RestoreLabProbe.dll'],
             'volumes': [*mounts, bind(WORK / 'RestoreLabProbe.dll', '/app/RestoreLabProbe.dll')]}
    proxy = {k: v for k, v in base.items() if k not in ['volumes', 'environment', 'networks', 'logging']}
    proxy.update(environment={'DOTNET_EnableDiagnostics': '0'},
                 networks={'isolated': {'aliases': ['egress']}, 'outbound': {'gw_priority': 1}},
                 entrypoint=['dotnet', 'exec', '--runtimeconfig', '/app/Sikkerheit.Host.runtimeconfig.json', '/app/RestoreLabProxy.dll'],
                 volumes=[bind(WORK / 'RestoreLabProxy.dll', '/app/RestoreLabProxy.dll')],
                 logging={'driver': 'json-file', 'options': {'max-size': '1m', 'max-file': '1'}})
    db = {'image': PG_IMAGE, 'pull_policy': 'never', 'user': '70:70', 'read_only': True,
          'cap_drop': ['ALL'], 'security_opt': ['no-new-privileges:true'], 'mem_limit': '512m', 'cpus': 1,
          'tmpfs': ['/tmp:rw,noexec,nosuid,size=32m,mode=1777', '/var/run/postgresql:rw,nosuid,size=4m,uid=70,gid=70'],
          'environment': {'POSTGRES_DB': 'postgres', 'POSTGRES_PASSWORD_FILE': '/run/sikkerheit-db/admin-password',
                          'POSTGRES_INITDB_ARGS': '--auth-host=scram-sha-256'},
          'command': ['postgres', '-c', 'config_file=/etc/postgresql/sikkerheit.conf'],
          'volumes': [{'type': 'volume', 'source': 'database', 'target': '/var/lib/postgresql/data'},
                      subpath('db-secrets', '/run/sikkerheit-db'), bind(WORK / 'postgres.conf', '/etc/postgresql/sikkerheit.conf'),
                      bind(WORK / 'pg_hba.conf', '/etc/postgresql/sikkerheit-hba.conf'),
                      bind(WORK / 'init-db.sql', '/docker-entrypoint-initdb.d/01-sikkerheit.sql')],
          'networks': {'isolated': {'aliases': ['db']}}, 'restart': 'no', 'logging': {'driver': 'none'}}
    document = {'name': PROJECT, 'services': {'db': db, 'egress': proxy, 'replay': replay, 'probe': probe,
                'app': {**base, 'ports': ['127.0.0.1:' + str(port) + ':8080']}},
                'networks': {'isolated': {'internal': True}, 'outbound': {}},
                'volumes': {'material': {'external': True, 'name': MATERIAL}, 'database': {'external': True, 'name': DATABASE}}}
    with COMPOSE.open('x') as out: json.dump(document, out, indent=2)
    COMPOSE.chmod(0o600)
    save('lab-identity', {'project': PROJECT, 'imageId': IMAGE, 'databaseImageId': PG_IMAGE, 'port': port,
         'vpsContacted': False, 'microsoftEgress': 'blocked', 'externalAccess': 'AWS journal through exact-host CONNECT proxy only'})
    compose('config', '--quiet', phase='compose-validate')


PERMISSIONS = '''
for d in config runtime-secrets certificates; do
  chown -R 0:1654 /lab/$d; find /lab/$d -type d -exec chmod 750 {} +; find /lab/$d -type f -exec chmod 440 {} +;
done
for d in dataprotection files; do
  chown -R 1654:1654 /lab/$d; find /lab/$d -type d -exec chmod 700 {} +; find /lab/$d -type f -exec chmod 600 {} +;
done
chown -R 0:70 /lab/db-secrets; chmod 750 /lab/db-secrets; chmod 640 /lab/db-secrets/*
if test -d /lab/restore-credentials; then chown -R 0:1654 /lab/restore-credentials; chmod 750 /lab/restore-credentials; chmod 440 /lab/restore-credentials/*; fi
'''


def copy_material(phase, names=None):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as archive:
        for p in sorted(INSTALL.iterdir()) if names is None else [INSTALL / name for name in names]:
            archive.add(p, arcname=p.name, recursive=True)
    docker('run', '--rm', '-i', '--pull=never', '--network=none', '--read-only', '--user=0:0',
           '--mount', 'type=volume,src=' + MATERIAL + ',dst=/lab', '--entrypoint=/bin/sh', IMAGE,
           '-euc', 'tar -xf - -C /lab\n' + PERMISSIONS, phase=phase, data=stream.getvalue())


def start_database():
    docker('run', '--rm', '--pull=never', '--network=none', '--read-only', '--user=0:0',
           '--mount', 'type=volume,src=' + DATABASE + ',dst=/pgdata', '--entrypoint=/bin/sh', IMAGE,
           '-euc', 'chown 70:70 /pgdata; chmod 700 /pgdata', phase='database-permissions')
    compose('up', '--detach', '--no-deps', 'db', phase='start-database')
    for i in range(60):
        result = subprocess.run([DOCKER, 'compose', '--project-name', PROJECT, '--file', str(COMPOSE),
                 'exec', '-T', 'db', 'pg_isready', '-U', 'postgres'], capture_output=True)
        if result.returncode == 0: return
        time.sleep(1)
    raise ValueError('database_not_ready')


def import_database():
    import backup
    from restore_database import restore_database
    backup.COMPOSE = COMPOSE
    operations = backup.Operations(INSTALL, PROJECT, require_backup_credentials=False, load_repository_credentials=False)
    operations.environment.pop('SIKKERHEIT_COMPOSE_OVERRIDE', None)
    try:
        restore_database(operations)
    except subprocess.CalledProcessError as error:
        (WORK / 'database-import-failure.private').write_bytes((error.stdout or b'') + (error.stderr or b''))
        raise ValueError('database_import_failed') from None
    save('database-import', {'productionRestoreDatabaseCodeUsed': True, 'databaseImported': True,
                            'replayRequired': True, 'serviceStartAllowed': False})


if __name__ == '__main__':
    import sys
    os.umask(0o077)
    {'configure': configure, 'copy': lambda: copy_material('copy-initial-material'), 'db': start_database,
     'import': import_database, 'sync': lambda: copy_material('copy-local-safe-config', ['config', 'runtime-secrets', 'restore-credentials'])}[sys.argv[1]]()
