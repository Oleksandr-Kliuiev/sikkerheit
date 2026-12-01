"""Owned native Host/runner/scanner/PG lab. Only synthetic loopback targets; no production application changes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import stat
import socket
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import native_lab_bootstrap as lab
import native_host_lab as host
from transport_tunnel.stream import forward
from tls_fixtures import TlsFixture
from native_transport_diagnostics import capture_before_delete


class Proxy:
    def __init__(self, port, control):
        self.destination, self.control = port, control
        self.stop = threading.Event(); self.children = []; self.counts = {}
        self.listener = socket.socket(); self.listener.bind(('127.0.0.1', 0)); self.listener.listen(8); self.listener.settimeout(.1)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True); self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try: client, _ = self.listener.accept()
            except socket.timeout: continue
            except OSError: return
            action = self.control.read_text() if self.control.exists() else 'blocked'
            self.counts[action] = self.counts.get(action, 0) + 1
            child = threading.Thread(target=self.handle, args=(client, action), daemon=True)
            self.children.append(child); child.start()

    def handle(self, client, action):
        def check():
            if self.stop.is_set(): raise OSError('stopped')
        try:
            with client:
                if action not in ('success', 'slow_success'):
                    client.settimeout(.1)
                    until = time.monotonic() + 10
                    while not self.stop.is_set() and time.monotonic() < until:
                        try:
                            if not client.recv(4096): break
                        except socket.timeout: continue
                else:
                    if action == 'slow_success': time.sleep(.25)
                    with socket.create_connection(('127.0.0.1', self.destination), timeout=2) as remote:
                        forward(client, remote, check=check, consume=lambda _: None, idle_seconds=3)
        except Exception: pass

    def close(self):
        self.stop.set(); self.listener.close(); self.thread.join(timeout=1)
        for child in self.children: child.join(timeout=2)
        if any(child.is_alive() for child in self.children): raise ValueError('fixture_proxy_remaining')


class SshFixture:
    def __init__(self, root): self.root = root; self.child = None
    def __enter__(self):
        self.root.mkdir(mode=0o700)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0)); self.port = listener.getsockname()[1]
        self.key = self.root / 'host-key'
        host.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.key)])
        settings = [f'Port {self.port}', 'ListenAddress 127.0.0.1', f'HostKey {self.key}',
                    f'PidFile {self.root / "sshd.pid"}', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no',
                    'PubkeyAuthentication no', 'PermitRootLogin no', 'AllowUsers sikkerheit-nonexistent-fixture-user',
                    'UsePAM no', 'LoginGraceTime 10', 'MaxStartups 2:30:4', 'LogLevel ERROR',
                    'KexAlgorithms mlkem768x25519-sha256', 'HostKeyAlgorithms ssh-ed25519',
                    'Ciphers aes128-gcm@openssh.com', 'MACs hmac-sha2-256-etm@openssh.com']
        self.config = self.root / 'sshd_config'; self.config.write_text('\n'.join(settings) + '\n'); self.config.chmod(0o600)
        host.run(['/usr/sbin/sshd', '-t', '-f', str(self.config)])
        self.log = (self.root / 'sshd.log').open('wb')
        self.child = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', str(self.config)], stdout=subprocess.DEVNULL,
                                      stderr=self.log, start_new_session=True,
                                      env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
        until = time.monotonic() + 5
        while True:
            if self.child.poll() is not None or time.monotonic() >= until: raise ValueError('sshd_not_ready')
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=.1): return self
            except OSError: time.sleep(.05)
    def __exit__(self, *_):
        if self.child is not None and self.child.poll() is None:
            os.killpg(self.child.pid, signal.SIGTERM); self.child.wait(timeout=5)
        if hasattr(self, 'log'): self.log.close()
        for path in (self.key, Path(str(self.key) + '.pub')): path.unlink(missing_ok=True)
        with socket.socket() as check:
            if check.connect_ex(('127.0.0.1', self.port)) == 0: raise ValueError('sshd_listener_remaining')


class HttpFixture:
    def __enter__(self):
        self.hosts = []
        fixture = self
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                fixture.hosts.append(self.headers.get('Host'))
                body, content = {'/': (b'<title>Index of /</title>', 'text/html'),
                    '/.git/HEAD': (b'ref: refs/heads/synthetic\n', 'text/plain'),
                    '/v2/_catalog': (b'{"repositories":["synthetic"]}', 'application/json')}.get(self.path, (b'', 'text/plain'))
                self.send_response(200 if body else 404); self.send_header('Content-Type', content)
                self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self, *_): pass
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler); self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start(); return self
    def __exit__(self, *_):
        self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True); parser.add_argument('--bundle-sha256', required=True)
    parser.add_argument('--image-archive', type=Path, required=True); parser.add_argument('--archive-sha256', required=True)
    parser.add_argument('--image', required=True); parser.add_argument('--adapter', choices=('ssh-audit', 'testssl', 'nuclei'), required=True)
    parser.add_argument('--scenario', choices=('standard', 'load', 'slots', 'expired'), default='standard')
    parser.add_argument('--attempt', type=int, required=True)
    args = parser.parse_args()
    if os.getuid() != 0 or lab.owned()['uid'] != 60050 or not 1 <= args.attempt <= 99: raise ValueError('owned_native_lab_required')
    if hashlib.sha256(args.image_archive.read_bytes()).hexdigest() != args.archive_sha256: raise ValueError('image_archive_changed')
    state = lab.STATE / f'managed-transport-{args.attempt:02d}'; state.mkdir(mode=0o700); host.STATE = state
    host.prepare_identity(); executable = host.unpack(args.bundle, args.bundle_sha256).with_name('TransportHostProbe')
    home = host.HOST_HOME / f'transport-{args.attempt:02d}'; home.mkdir(mode=0o700); os.chown(home, host.HOST_ID, host.HOST_ID)
    work = home / 'work'; work.mkdir(mode=0o700); os.chown(work, host.HOST_ID, host.HOST_ID)
    runner_home = lab.HOME_DIRECTORY / f'managed-transport-{args.attempt:02d}'; runner_home.mkdir(mode=0o700); os.chown(runner_home, 60050, 60050)
    endpoint_root = Path(f'/run/sktrn-{args.attempt:02d}'); endpoint_root.mkdir(mode=0o2750); os.chown(endpoint_root, 60050, 60052); endpoint_root.chmod(0o2750)
    broker_root = Path(f'/run/sktcp-{args.attempt:02d}'); broker_root.mkdir(mode=0o2750); os.chown(broker_root, 60051, 60052); broker_root.chmod(0o2750)
    before = lab.neighbors(); (state / 'neighbors-before.json').write_text(json.dumps(before, indent=2) + '\n')
    container = service = child = proxy = None; service_pid = None; result = {'passed': False}
    instance = uuid.uuid4().hex
    try:
        lab.finish(expected_neighbors=before)
        args.image_archive.chmod(0o644)
        lab.as_user(60050, 'docker', 'load', '--input', str(args.image_archive), timeout=120)
        details = json.loads(lab.as_user(60050, 'docker', 'image', 'inspect', '--format',
            '{"id":{{json .Id}},"architecture":{{json .Architecture}},"user":{{json .Config.User}}}', args.image))
        if details != {'id': args.image, 'architecture': 'amd64', 'user': '65532:65532'}: raise ValueError('image_identity_mismatch')
        key = os.urandom(32); host.private(runner_home / 'auth.key', key, 60050, 60050); host.private(home / 'auth.key', key, 60051, 60051)
        checks = ['ssh_algorithms'] if args.adapter == 'ssh-audit' else ['sikkerheit-directory-index', 'sikkerheit-git-head', 'sikkerheit-docker-catalog'] if args.adapter == 'nuclei' else ['certificate_chain', 'certificate_hostname', 'certificate_expiry', 'tls_protocols', 'tls_ciphers']
        host.private(runner_home / 'config.json', json.dumps({'schemaVersion': 'sikkerheit-transport-config-v2', 'hostUid': 60051, 'slots': 2,
            'brokerDirectory': str(broker_root), 'profiles': [{'adapter': args.adapter, 'imageId': args.image, 'checks': checks}]}).encode(), 60050, 60050)
        secrets = state / 'db-secrets'; secrets.mkdir(mode=0o700); os.chown(secrets, 70, 70)
        admin, owner, app = (os.urandom(32).hex() for _ in range(3))
        host.private(secrets / 'password', admin.encode(), 70, 70)
        host.private(secrets / 'pgpass', ('*:*:*:postgres:' + admin + '\n').encode(), 70, 70)
        dbsocket = home / 'db-socket'; dbsocket.mkdir(mode=0o777); dbsocket.chmod(0o777); os.chown(dbsocket, 60051, 60051)
        image = host.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', 'postgres:17.11-alpine3.24']).decode().strip()
        container = host.run(['docker', 'create', '--pull', 'never', '--label', 'sikkerheit.external.transporthost=' + instance,
            '--network', 'none', '--user', '70:70', '--memory', '384m', '--cpus', '0.5', '--pids-limit', '64',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--tmpfs', '/var/lib/postgresql/data:rw,nosuid,nodev,size=268435456,uid=70,gid=70,mode=0700',
            '--mount', f'type=bind,src={secrets},dst=/run/secrets,readonly', '--mount', f'type=bind,src={dbsocket},dst=/var/run/postgresql',
            '--env', 'POSTGRES_PASSWORD_FILE=/run/secrets/password', '--env', 'POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256',
            image, 'postgres', '-c', 'listen_addresses=', '-c', 'unix_socket_permissions=0777']).decode().strip()
        (state / 'container.json').write_text(json.dumps({'id': container, 'owner': instance}) + '\n')
        host.run(['docker', 'start', container]); until = time.monotonic() + 30
        while True:
            process = subprocess.run(['docker', 'exec', container, 'cat', '/proc/1/comm'], capture_output=True)
            if process.stdout.strip() == b'postgres' and not subprocess.run(['docker', 'exec', container, 'pg_isready', '-q'], capture_output=True).returncode: break
            if time.monotonic() >= until: raise ValueError('postgres_not_ready')
            time.sleep(.2)
        sql = (f"create role sikkerheit_owner login password '{owner}';\ncreate role sikkerheit_app login password '{app}' nobypassrls;\n"
               'create database sikkerheit_native owner sikkerheit_owner;\n').encode()
        host.run(['docker', 'exec', '-i', '--env', 'PGPASSFILE=/run/secrets/pgpass', container, 'psql', '--no-psqlrc', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres'], data=sql)
        def connection(user, password):
            return f'Host={dbsocket};Database=sikkerheit_native;Username={user};Password={password};SSL Mode=Disable;Timeout=5;Command Timeout=15'
        fixture = SshFixture(state / 'ssh-fixture') if args.adapter == 'ssh-audit' else HttpFixture() if args.adapter == 'nuclei' else TlsFixture(state / 'tls-fixture', 'modern', 'tls')
        with fixture:
            proxy = Proxy(fixture.port, work / 'fixture-action.txt')
            config = {'appConnectionString': connection('sikkerheit_app', app), 'ownerConnectionString': None,
                      'socketPath': str(endpoint_root / 'runner.sock'), 'keyFile': str(home / 'auth.key'), 'imageId': args.image,
                      'workDirectory': str(work), 'brokerDirectory': str(broker_root), 'fixturePort': proxy.port, 'adapter': args.adapter}
            host.private(home / 'config.json', json.dumps(config).encode(), 60051, 60051)
            host.private(state / 'owner-config.json', json.dumps({**config, 'ownerConnectionString': connection('sikkerheit_owner', owner)}).encode(), 0, 0)
            host.run([str(executable), 'migrate', str(state / 'owner-config.json'), str(state)], timeout=90)
            owner_output = work / 'owner-tests'; owner_output.mkdir(mode=0o700); os.chown(owner_output, 60051, 60051)
            host.run([str(executable), 'owner-tests', str(home / 'config.json'), str(owner_output)], uid=60051, timeout=30)
            result['ownership'] = json.loads((owner_output / 'result.json').read_text())
            environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'XDG_RUNTIME_DIR': '/run/user/60050', 'DOCKER_HOST': 'unix:///run/user/60050/docker.sock'}
            with (state / 'service.log').open('wb') as log:
                def start_service():
                    nonlocal service, service_pid
                    endpoint = Path(config['socketPath']); old_inode = endpoint.lstat().st_ino if endpoint.exists() else None
                    service = subprocess.Popen(['runuser', '-u', lab.USER, '--', 'python3', '-I', '-B', str(Path(__file__).with_name('transport_service.py')),
                        '--socket', config['socketPath'], '--key', str(runner_home / 'auth.key'), '--config', str(runner_home / 'config.json'),
                        '--state', str(runner_home / 'state-v2')], stdout=subprocess.DEVNULL, stderr=log, env=environment)
                    until = time.monotonic() + 20
                    while not endpoint.exists() or endpoint.lstat().st_ino == old_inode:
                        if service.poll() is not None or time.monotonic() >= until: raise ValueError('transport_service_not_ready')
                        time.sleep(.05)
                    service_pid = host.owned_child(service, 60050)
                def slot_containers(running=False):
                    args = ['docker', 'ps', '-q', '--no-trunc', '--filter', 'label=sikkerheit.transport.managed.slot']
                    if not running: args.insert(2, '-a')
                    ids = lab.as_user(60050, *args).split()
                    if len(ids) > 2: raise ValueError('transport_capacity_exceeded')
                    for cid in ids:
                        actual = lab.as_user(60050, 'docker', 'inspect', '--format', '{{.Config.Image}}', cid)
                        if actual != args_image: raise ValueError('foreign_transport_slot_image')
                    return ids
                args_image = args.image
                start_service()
                denied_read = ('import pathlib,sys\ntry: pathlib.Path(sys.argv[1]).read_bytes()\n'
                               'except PermissionError: sys.exit(0)\nsys.exit(1)\n')
                host.run(['python3', '-I', '-c', denied_read, str(runner_home / 'auth.key')], uid=60051)
                host.run(['python3', '-I', '-c', denied_read, str(home / 'config.json')], uid=60050)
                denied_connect = ('import socket,sys\ns=socket.socket(socket.AF_UNIX)\ntry: s.connect(sys.argv[1])\n'
                                  'except PermissionError: sys.exit(0)\nsys.exit(1)\n')
                for endpoint in ('/run/user/60050/docker.sock', '/var/run/docker.sock'):
                    host.run(['python3', '-I', '-c', denied_connect, endpoint], uid=60051)
                host.run(['python3', '-I', '-c', denied_connect, config['socketPath']], uid=pwd.getpwnam('nobody').pw_uid)
                denied_write = ('import os,pathlib,sys\np=pathlib.Path(sys.argv[1])/"runner-write-probe"\ntry:\n'
                                ' fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)\nexcept PermissionError: sys.exit(0)\n'
                                'os.close(fd);p.unlink();sys.exit(1)\n')
                host.run(['python3', '-I', '-c', denied_write, str(broker_root)], uid=60050)
                result['distinctUidPermissionNegativesPassed'] = True
                modes = {'standard': ('run', 'prepare-restart', 'resume'), 'load': ('load',),
                         'slots': ('prepare-slots', 'after-slots'), 'expired': ('expired',)}[args.scenario]
                for mode in modes:
                    output = work / mode; output.mkdir(mode=0o700); os.chown(output, 60051, 60051)
                    with (state / (mode + '.log')).open('wb') as child_log:
                        child = subprocess.Popen(['runuser', '-u', host.HOST, '--', str(executable), mode, str(home / 'config.json'), str(output)],
                            stdout=child_log, stderr=child_log, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
                        if mode == 'prepare-restart':
                            until = time.monotonic() + 25
                            while not (output / 'ready.json').exists():
                                if child.poll() is not None or time.monotonic() >= until: raise ValueError('restart_checkpoint_not_ready')
                                time.sleep(.02)
                            ready = json.loads((output / 'ready.json').read_text()); pid = host.owned_child(child, 60051)
                            if ready['processId'] != pid: raise ValueError('host_process_changed')
                            capabilities = list(broker_root.glob('*.sock'))
                            if len(capabilities) != 1: raise ValueError('single_active_capability_required')
                            host.run(['python3', '-I', '-c', denied_connect, str(capabilities[0])], uid=pwd.getpwnam('nobody').pw_uid)
                            os.kill(pid, signal.SIGKILL)
                            if child.wait(timeout=5) == 0: raise ValueError('host_crash_not_observed')
                            result['actualHostSigkill'] = True
                        elif mode == 'prepare-slots':
                            until = time.monotonic() + 30
                            while not (output / 'ready.json').exists():
                                if child.poll() is not None or time.monotonic() >= until: raise ValueError('two_slot_checkpoint_not_ready')
                                time.sleep(.02)
                            old = slot_containers(running=True)
                            if len(old) != 2: raise ValueError('two_live_slot_containers_required')
                            os.kill(service_pid, signal.SIGKILL); service.wait(timeout=5)
                            if service.returncode == 0: raise ValueError('runner_crash_not_observed')
                            if len(slot_containers()) != 2: raise ValueError('two_owned_orphans_required')
                            if child.wait(timeout=30) != 0: raise ValueError('host_did_not_fence_runner_crash')
                            result[mode] = json.loads((output / 'result.json').read_text())
                            start_service()
                            if slot_containers(): raise ValueError('runner_restart_did_not_reap_both_slots')
                            result['twoRunnerOrphansReaped'] = old
                        else:
                            peak = 0
                            if mode == 'load':
                                until = time.monotonic() + 260
                                while child.poll() is None:
                                    peak = max(peak, len(slot_containers(running=True)))
                                    if time.monotonic() >= until: raise ValueError('native_load_timeout')
                                    time.sleep(.5)
                                if peak != 2: raise ValueError('two_actual_running_containers_not_observed')
                                result['peakRunningOwnedContainers'] = peak
                            if child.wait(timeout=260) != 0: raise ValueError('transport_host_' + mode + '_failed')
                            result[mode] = json.loads((output / 'result.json').read_text())
                    child = None
            result.update({'passed': all(result[mode]['passed'] for mode in modes if mode != 'prepare-restart'), 'fixtureConnections': proxy.counts,
                           'adapter': args.adapter, 'image': args.image, 'productionDeploymentChanged': False})
    finally:
        cleanup_errors = []
        def cleanup_stage(name, action):
            try: return action()
            except Exception:
                cleanup_errors.append(name); result['passed'] = False; return None
        if child is not None and child.poll() is None:
            cleanup_stage('stop_host', lambda: (os.kill(host.owned_child(child, 60051), signal.SIGTERM), child.wait(timeout=10)))
        if service is not None and service.poll() is None:
            cleanup_stage('stop_runner', lambda: (os.kill(service_pid or host.owned_child(service, 60050), signal.SIGTERM), service.wait(timeout=15)))
        if proxy is not None: cleanup_stage('close_fixture_proxy', proxy.close)
        if container is not None:
            result['terminalDiagnostics'] = cleanup_stage('capture_terminal_state', lambda: capture_before_delete(state, container, args.adapter,
                lambda: host.run(['docker', 'rm', '--force', container]))) or {'status': 'invalid', 'pgRemoved': False}
            if result['terminalDiagnostics']['status'] != 'captured' or not result['terminalDiagnostics']['pgRemoved']:
                result['passed'] = False
        # Stop/reap only this recorded runner controller, including an orphan after a failed request.
        if service_pid is not None:
            ids = cleanup_stage('verify_runner_containers', lambda: lab.as_user(60050, 'docker', 'ps', '-a', '-q', '--no-trunc').split())
            if ids: cleanup_errors.append('owned_rootless_containers_remaining'); result['passed'] = False
        cleanup_stage('stop_user_manager', lambda: lab.run('systemctl', 'stop', 'user@60050.service'))
        for root in (runner_home, home, state / 'db-secrets'):
            for name in ('auth.key', 'config.json', 'password', 'pgpass'):
                cleanup_stage('remove_private_material', lambda root=root, name=name: (root / name).unlink(missing_ok=True))
        cleanup_stage('remove_owner_config', lambda: (state / 'owner-config.json').unlink(missing_ok=True))
        gate = broker_root / '.gate'
        if gate.exists():
            info = gate.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 60051 or info.st_mode & 0o777 != 0o600 or info.st_size:
                cleanup_errors.append('unowned_broker_gate'); result['passed'] = False
            else: cleanup_stage('remove_owned_broker_gate', gate.unlink)
        if any(broker_root.iterdir()): result['brokerPathsRemaining'] = [p.name for p in broker_root.iterdir()]
        else: cleanup_stage('remove_empty_broker_directory', broker_root.rmdir)
        if endpoint_root.exists() and not any(endpoint_root.iterdir()): cleanup_stage('remove_empty_runner_directory', endpoint_root.rmdir)
        after = lab.neighbors(); (state / 'neighbors-after.json').write_text(json.dumps(after, indent=2) + '\n')
        result['neighborsPreserved'] = len(before)
        result['cleanupErrors'] = cleanup_errors
        (state / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        if before != after: raise ValueError('neighbor_baseline_changed')
        if container is not None and result['terminalDiagnostics']['status'] != 'captured':
            raise ValueError('terminal_diagnostic_capture_invalid')
        if cleanup_errors: raise ValueError('native_cleanup_incomplete')
    print(json.dumps(result))


if __name__ == '__main__': main()
