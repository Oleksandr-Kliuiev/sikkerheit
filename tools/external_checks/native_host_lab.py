"""Run the real Host/queue/DB qualification under a second UID. Only owned disposable resources are used."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import grp
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_lab_bootstrap as lab

HOST = 'sikkerheit-scanhost'
HOST_ID = 60051
SHARED = 'sikkerheit-scansocket'
SHARED_ID = 60052
HOST_HOME = Path('/var/lib/sikkerheit-scanhost')
SOCKET_DIR = Path('/run/sikkerheit-native-scanner')
STATE = lab.STATE / 'host-qualification'
BINARIES = Path('/opt/sikkerheit-scanlab-nativehost')


def run(args, *, uid=None, data=None, timeout=120):
    environment = None
    if uid is not None:
        args = ['runuser', '-u', pwd.getpwuid(uid).pw_name, '--', *args]
        environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
    try:
        return subprocess.run(args, input=data, capture_output=True, timeout=timeout, check=True, env=environment).stdout
    except subprocess.CalledProcessError as error:
        if STATE.is_dir():
            message = re.sub(r'[0-9a-fA-F]{64}', '[redacted]', (error.stderr or b'').decode('utf-8', errors='replace'))
            (STATE / 'command-failure.log').write_text(message)
        raise


def private(path, data, uid, gid):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchown(fd, uid, gid)
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data)
    finally:
        os.close(fd)


def identity_free(number):
    for lookup in (pwd.getpwuid, grp.getgrgid):
        try:
            lookup(number)
        except KeyError:
            continue
        raise ValueError('numeric_identity_in_use')
    for path in Path('/proc').glob('[0-9]*/status'):
        try:
            lines = path.read_text().splitlines()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if any(str(number) in line.split()[1:] for line in lines if line.startswith(('Uid:', 'Gid:'))):
            raise ValueError('numeric_identity_in_use')


def prepare_identity():
    if HOST_HOME.exists():
        account = pwd.getpwnam(HOST)
        if account.pw_uid != HOST_ID or account.pw_dir != str(HOST_HOME) or not (lab.STATE / 'host-owner.json').is_file():
            raise ValueError('existing_host_identity_not_owned')
        return
    identity_free(HOST_ID); identity_free(SHARED_ID)
    for name in (HOST, SHARED):
        try:
            grp.getgrnam(name)
        except KeyError:
            continue
        raise ValueError('existing_group_not_owned')
    run(['groupadd', '--gid', str(HOST_ID), HOST])
    run(['groupadd', '--gid', str(SHARED_ID), SHARED])
    run(['useradd', '--uid', str(HOST_ID), '--gid', str(HOST_ID), '--groups', SHARED,
         '--home-dir', str(HOST_HOME), '--create-home', '--shell', '/usr/sbin/nologin', HOST])
    run(['usermod', '--append', '--groups', SHARED, lab.USER])
    HOST_HOME.chmod(0o700)
    private(lab.STATE / 'host-owner.json', json.dumps({'uid': HOST_ID, 'gid': HOST_ID, 'socketGid': SHARED_ID}).encode(), 0, 0)


def unpack(bundle, expected):
    with bundle.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
            raise ValueError('bundle_digest_mismatch')
    parent = BINARIES
    parent.mkdir(mode=0o755, exist_ok=True)
    destination = parent / expected
    marker = parent / (expected + '.verified.json')
    if destination.exists():
        if marker.is_symlink() or not marker.is_file() or marker.stat().st_uid != os.getuid():
            raise ValueError('existing_native_bundle_not_owned')
        stored = json.loads(marker.read_text())
        for name, digest in stored.items():
            path = destination / name
            if path.is_symlink() or not path.is_file(): raise ValueError('native_binary_changed')
            with path.open('rb') as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != digest: raise ValueError('native_binary_changed')
        if {str(p.relative_to(destination)) for p in destination.rglob('*') if p.is_file()} != set(stored):
            raise ValueError('native_binary_changed')
        return destination / 'NativeHostProbe'
    destination.mkdir(mode=0o755, exist_ok=False)
    with tarfile.open(bundle) as archive:
        archive.extractall(destination, filter='data')
    if any(p.is_symlink() for p in destination.rglob('*')):
        raise ValueError('regular_native_binary_required')
    hashes = {}
    for path in destination.rglob('*'):
        if path.is_file():
            with path.open('rb') as stream: hashes[str(path.relative_to(destination))] = hashlib.file_digest(stream, 'sha256').hexdigest()
    marker.write_text(json.dumps(hashes, indent=2) + '\n')
    return destination / 'NativeHostProbe'


def same_neighbors(before):
    if lab.neighbors() != before:
        raise ValueError('neighbor_baseline_changed')


def owned_child(process, uid):
    def matches(pid):
        try:
            return any(line.startswith('Uid:') and int(line.split()[1]) == uid
                       for line in Path(f'/proc/{pid}/status').read_text().splitlines())
        except FileNotFoundError:
            return False
    if matches(process.pid):
        return process.pid
    children = Path(f'/proc/{process.pid}/task/{process.pid}/children').read_text().split()
    selected = [int(pid) for pid in children if matches(pid)]
    if len(selected) != 1: raise ValueError('owned_process_identity_required')
    return selected[0]


def main():
    global STATE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--attempt', type=int, default=1)
    parser.add_argument('--scenario', choices=('full', 'early', 'parser', 'live'), default='full')
    parser.add_argument('--live-domain', choices=('vardahei.tech', 'gmail.com'))
    parser.add_argument('--normalizer-runtime', type=Path, default=lab.HOME_DIRECTORY / 'qualification')
    args = parser.parse_args()
    if (args.scenario == 'live') != bool(args.live_domain): raise ValueError('explicit_live_domain_required')
    if not 1 <= args.attempt <= 99: raise ValueError('invalid_attempt')
    STATE = lab.STATE / f'host-qualification-{args.attempt:02d}'
    if os.getuid() != 0 or lab.owned()['uid'] != lab.LAB_ID:
        raise ValueError('owned_root_linux_lab_required')
    before = lab.neighbors()
    if STATE.exists() or SOCKET_DIR.exists():
        raise ValueError('fresh_host_qualification_required')
    STATE.mkdir(mode=0o700)
    prepare_identity()
    executable = unpack(args.bundle, args.expected_sha256)
    probe_home = HOST_HOME / f'attempt-{args.attempt:02d}'
    probe_home.mkdir(mode=0o700); os.chown(probe_home, HOST_ID, HOST_ID)
    instance = uuid.uuid4().hex
    container = None
    service = None
    child = None
    socket_inode = None
    normalizer_pid = None
    config_dir = lab.HOME_DIRECTORY / f'.host-normalizer-{args.attempt:02d}'
    outcome = {'passed': False, 'controllerInstance': instance,
               'network': 'live_dns_https' if args.scenario == 'live' else 'synthetic_only'}
    try:
        lab.finish()
        config_dir.mkdir(mode=0o700); os.chown(config_dir, lab.LAB_ID, lab.LAB_ID)
        SOCKET_DIR.mkdir(mode=0o2750); os.chown(SOCKET_DIR, lab.LAB_ID, SHARED_ID); SOCKET_DIR.chmod(0o2750)
        key = os.urandom(32)
        private(config_dir / 'auth.key', key, lab.LAB_ID, lab.LAB_ID)
        private(config_dir / 'config.json', json.dumps({'schemaVersion': 'sikkerheit-normalizer-config-v1', 'mode': 'managed',
                'images': ['sha256:23071599c0dee78798b16b39420f96384eced1d16c120d147be9dcbb6ba49e28']}).encode(), lab.LAB_ID, lab.LAB_ID)
        private(probe_home / 'auth.key', key, HOST_ID, HOST_ID)
        secrets = STATE / 'db-secrets'; secrets.mkdir(mode=0o700); os.chown(secrets, 70, 70)
        admin = os.urandom(32).hex(); owner = os.urandom(32).hex(); app = os.urandom(32).hex()
        private(secrets / 'password', admin.encode(), 70, 70)
        private(secrets / 'pgpass', ('*:*:*:postgres:' + admin + '\n').encode(), 70, 70)
        dbsocket = probe_home / 'db-socket'; dbsocket.mkdir(mode=0o777); dbsocket.chmod(0o777); os.chown(dbsocket, HOST_ID, HOST_ID)
        image = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', 'postgres:17.11-alpine3.24']).decode().strip()
        container = run(['docker', 'create', '--label', 'sikkerheit.external.nativehost=' + instance,
            '--network', 'none', '--user', '70:70', '--memory', '384m', '--cpus', '0.5', '--pids-limit', '64',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--tmpfs', '/var/lib/postgresql/data:rw,nosuid,nodev,size=268435456,uid=70,gid=70,mode=0700',
            '--mount', f'type=bind,src={secrets},dst=/run/secrets,readonly',
            '--mount', f'type=bind,src={dbsocket},dst=/var/run/postgresql',
            '--env', 'POSTGRES_PASSWORD_FILE=/run/secrets/password',
            '--env', 'POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256',
            image, 'postgres', '-c', 'listen_addresses=', '-c', 'unix_socket_permissions=0777']).decode().strip()
        private(STATE / 'container.json', json.dumps({'id': container, 'instance': instance}).encode(), 0, 0)
        run(['docker', 'start', container])
        deadline = time.monotonic() + 30
        while True:
            # pg_isready also succeeds for entrypoint's temporary init server. Wait for final PID 1 first.
            process = subprocess.run(['docker', 'exec', container, 'cat', '/proc/1/comm'], capture_output=True)
            if process.stdout.strip() == b'postgres' and not subprocess.run(['docker', 'exec', container, 'pg_isready', '-q'], capture_output=True).returncode:
                break
            if time.monotonic() >= deadline:
                raise ValueError('private_postgres_not_ready')
            time.sleep(0.2)
        sql = (f"create role sikkerheit_owner login password '{owner}';\n"
               f"create role sikkerheit_app login password '{app}' nobypassrls;\n"
               "create database sikkerheit_native owner sikkerheit_owner;\n").encode()
        run(['docker', 'exec', '-i', '--env', 'PGPASSFILE=/run/secrets/pgpass', container,
             'psql', '--no-psqlrc', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres'], data=sql)
        work = probe_home / 'work'; work.mkdir(mode=0o700); os.chown(work, HOST_ID, HOST_ID)
        def connection(user, password):
            return f'Host={dbsocket};Database=sikkerheit_native;Username={user};Password={password};SSL Mode=Disable;Timeout=5;Command Timeout=15'
        config = {'appConnectionString': connection('sikkerheit_app', app), 'ownerConnectionString': None,
                  'socketPath': str(SOCKET_DIR / 'runner.sock'), 'keyFile': str(probe_home / 'auth.key'),
                  'imageId': 'sha256:23071599c0dee78798b16b39420f96384eced1d16c120d147be9dcbb6ba49e28', 'workDirectory': str(work),
                  'liveDomain': args.live_domain}
        private(probe_home / 'config.json', json.dumps(config).encode(), HOST_ID, HOST_ID)
        private(STATE / 'owner-config.json', json.dumps({**config, 'ownerConnectionString': connection('sikkerheit_owner', owner)}).encode(), 0, 0)
        run([str(executable), 'migrate', str(STATE / 'owner-config.json'), str(STATE)], timeout=90)
        service_errors = (STATE / 'normalizer-stderr.log').open('wb')
        runner_env = {key: value for key, value in lab.user_environment(lab.LAB_ID).items()
                      if key in ('XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS', 'DOCKER_HOST')}
        runner_env.update({'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
        service = subprocess.Popen(['runuser', '-u', lab.USER, '--', 'python3', '-I',
            str(args.normalizer_runtime / 'normalizer_service.py'), '--socket', config['socketPath'],
            '--key', str(config_dir / 'auth.key'), '--config', str(config_dir / 'config.json'), '--instance', instance],
            env=runner_env, stdout=subprocess.DEVNULL, stderr=service_errors)
        until = time.monotonic() + 10
        while not Path(config['socketPath']).exists():
            if service.poll() is not None or time.monotonic() >= until:
                raise ValueError('native_normalizer_not_ready')
            time.sleep(0.05)
        socket_inode = Path(config['socketPath']).stat().st_ino
        normalizer_pid = owned_child(service, lab.LAB_ID)
        outcome['socketMode'] = oct(Path(config['socketPath']).stat().st_mode & 0o777)
        outcome['socketGid'] = Path(config['socketPath']).stat().st_gid
        # Actual permission negatives, without reading either secret or exposing Docker to Host.
        denied = 'import pathlib,socket,sys\ntry:\n pathlib.Path(sys.argv[1]).read_bytes()\nexcept PermissionError: sys.exit(0)\nsys.exit(1)\n'
        run(['python3', '-I', '-c', denied, str(config_dir / 'auth.key')], uid=HOST_ID)
        run(['python3', '-I', '-c', denied, str(probe_home / 'config.json')], uid=lab.LAB_ID)
        connect_denied = 'import socket,sys\ns=socket.socket(socket.AF_UNIX)\ntry:\n s.connect(sys.argv[1])\nexcept PermissionError: sys.exit(0)\nsys.exit(1)\n'
        for path in (f'/run/user/{lab.LAB_ID}/docker.sock', '/var/run/docker.sock'):
            run(['python3', '-I', '-c', connect_denied, path], uid=HOST_ID)
        run(['python3', '-I', '-c', connect_denied, config['socketPath']], uid=pwd.getpwnam('nobody').pw_uid)
        outcome['distinctUidPermissionNegativesPassed'] = True
        outcome['childEnvironmentsSanitized'] = True
        modes = ('live',) if args.scenario == 'live' else ('parser-cancel', 'parser-revoke', 'parser-lease') if args.scenario == 'parser' else \
            ('prepare-early', 'resume-early') if args.scenario == 'early' else ('run', 'prepare-restart', 'resume')
        for mode in modes:
            output = work / mode; output.mkdir(mode=0o700); os.chown(output, HOST_ID, HOST_ID)
            log = (STATE / (mode + '.log')).open('wb')
            child = subprocess.Popen(['runuser', '-u', HOST, '--', str(executable), mode, str(probe_home / 'config.json'), str(output)],
                                     stdout=log, stderr=log, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
            if mode in ('prepare-restart', 'prepare-early'):
                until = time.monotonic() + 30
                while not (output / 'ready.json').exists():
                    if child.poll() is not None or time.monotonic() >= until:
                        raise ValueError('restart_checkpoint_not_ready')
                    time.sleep(0.1)
                pid = json.loads((output / 'ready.json').read_text())['processId']
                if pid != owned_child(child, HOST_ID): raise ValueError('host_process_handle_mismatch')
                info = Path(f'/proc/{pid}/status').read_text()
                if not any(line.startswith('Uid:') and int(line.split()[1]) == HOST_ID for line in info.splitlines()):
                    raise ValueError('host_process_identity_mismatch')
                os.kill(pid, signal.SIGKILL)
                if child.wait(timeout=10) == 0:
                    raise ValueError('host_crash_not_observed')
                outcome['hostCrashInjected'] = True
            else:
                if args.scenario == 'parser':
                    from native_parser_driver import exercise
                    outcome[mode + '-controller'] = exercise(child, output, instance, config['imageId'])
                if child.wait(timeout=300) != 0:
                    raise ValueError('native_host_' + mode + '_failed')
                outcome[mode] = json.loads((output / 'result.json').read_text())
            log.close(); child = None
        outcome['passed'] = all(outcome[mode]['passed'] for mode in modes) if args.scenario in ('parser', 'live') else \
            outcome['resume-early']['passed'] if args.scenario == 'early' else outcome['run']['passed'] and outcome['resume']['passed']
    finally:
        if child is not None and child.poll() is None:
            pid = owned_child(child, HOST_ID)
            os.kill(pid, signal.SIGTERM)
            try: child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.kill(pid, signal.SIGKILL); child.wait(timeout=5)
        if service is not None:
            if service.poll() is None:
                os.kill(normalizer_pid or owned_child(service, lab.LAB_ID), signal.SIGTERM)
            try:
                service.wait(timeout=25)
            except subprocess.TimeoutExpired:
                service.kill(); service.wait(timeout=5)
            outcome['normalizerExit'] = service.returncode
        if container is not None:
            run(['docker', 'rm', '--force', container])
        endpoint = SOCKET_DIR / 'runner.sock'
        if endpoint.exists() and socket_inode is not None and endpoint.stat().st_ino == socket_inode:
            endpoint.unlink()
        if SOCKET_DIR.exists() and not any(SOCKET_DIR.iterdir()): SOCKET_DIR.rmdir()
        lab.run('systemctl', 'stop', f'user@{lab.LAB_ID}.service')
        for path in [probe_home / 'auth.key', probe_home / 'config.json', STATE / 'owner-config.json',
                     config_dir / 'auth.key', *(STATE / 'db-secrets').glob('*')]:
            path.unlink(missing_ok=True)
        same_neighbors(before)
        outcome['neighborsPreserved'] = len(before)
        (STATE / 'result.json').write_text(json.dumps(outcome, indent=2) + '\n')
    print(json.dumps(outcome))


if __name__ == '__main__':
    main()
