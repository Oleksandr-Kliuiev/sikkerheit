"""Native OS fault injection against the exact parser: stop only its Python child, leaving the watchdog running."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_lab_bootstrap as lab
from normalizer_protocol import REQUEST, RECEIPT, ProtocolFailure, encode, digest, signature, send, receive
from native_host_lab import owned_child


from native_engine_probe import Engine


class Client:
    def __init__(self, endpoint, key, image):
        self.connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.connection.settimeout(30); self.connection.connect(str(endpoint))
        raw = encode({'schemaVersion': 'sikkerheit-checkdmarc-input-v1', 'domain': 'example.test',
                      'checks': ['spf'], 'dns': [], 'mtaStsPolicy': None})
        nonce, expiry = str(uuid.uuid4()), int(time.time()) + 30
        self.request = encode({'protocol': REQUEST, 'requestId': nonce, 'expiresAt': expiry, 'imageId': image,
            'executionBinding': 'c' * 64, 'inputSha256': digest(raw), 'input': base64.b64encode(raw).decode(),
            'signature': signature(key, (REQUEST, nonce, expiry, image, 'c' * 64, digest(raw)))})
        self.key, self.image = key, image
        self.done = threading.Event(); self.valid = False; self.error = None
        self.thread = threading.Thread(target=self.work, daemon=True); self.thread.start()

    def work(self):
        try:
            send(self.connection, self.request)
            reply = json.loads(receive(self.connection, time.monotonic() + 30))
            fields = (RECEIPT, reply['requestId'], reply['requestSha256'], reply['imageId'],
                      reply['executionBinding'], reply['outputSha256'], reply['executionMode'])
            output = base64.b64decode(reply['output'], validate=True)
            original = json.loads(self.request)
            self.valid = (reply['protocol'] == RECEIPT and reply['requestId'] == original['requestId']
                and reply['requestSha256'] == digest(self.request) and reply['imageId'] == self.image
                and reply['executionBinding'] == 'c' * 64 and reply['executionMode'] == 'managed'
                and digest(output) == reply['outputSha256'] and hmac.compare_digest(signature(self.key, fields), reply['signature'])
                and json.loads(output)['state'] == 'needs_input')
        except (OSError, ValueError, KeyError, TimeoutError, ProtocolFailure) as error:
            self.error = type(error).__name__
        finally:
            self.connection.close(); self.done.set()

    def wait(self, timeout=30):
        if not self.done.wait(timeout): raise ValueError('client_not_bounded')
        return self.valid

    def disconnect(self):
        self.connection.shutdown(socket.SHUT_RDWR); self.connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True); parser.add_argument('--image', required=True)
    parser.add_argument('--output', type=Path, required=True); parser.add_argument('--attempt', type=int, required=True)
    args = parser.parse_args()
    if os.getuid() != 0 or lab.owned()['uid'] != 60050 or not 1 <= args.attempt <= 99:
        raise ValueError('owned_native_lab_required')
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    before = lab.neighbors(); lab.finish()
    directory = lab.HOME_DIRECTORY / f'recovery-{args.attempt:02d}'
    directory.mkdir(mode=0o700); os.chown(directory, 60050, 60050)
    key = os.urandom(32)
    for name, data in [('key', key), ('config.json', encode({'schemaVersion': 'sikkerheit-normalizer-config-v1', 'mode': 'managed', 'images': [args.image]}))]:
        path = directory / name; path.write_bytes(data); path.chmod(0o600); os.chown(path, 60050, 60050)
    endpoint = directory / 'runner.sock'; engine = Engine()
    services = []; instances = []; clients = []; cases = []
    result = {'passed': False, 'imageId': args.image, 'network': 'none', 'cases': cases}
    def start():
        instance = uuid.uuid4().hex; instances.append(instance)
        errors = (args.output / ('service-' + instance + '.log')).open('wb')
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'DOCKER_HOST': 'unix:///run/user/60050/docker.sock',
               'XDG_RUNTIME_DIR': '/run/user/60050', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/60050/bus'}
        process = subprocess.Popen(['runuser', '-u', lab.USER, '--', 'python3', '-I', str(args.runtime / 'normalizer_service.py'),
            '--config', str(directory / 'config.json'), '--key', str(directory / 'key'), '--socket', str(endpoint), '--instance', instance],
            env=env, stdout=subprocess.DEVNULL, stderr=errors)
        services.append(process)
        until = time.monotonic() + 10
        while not endpoint.exists():
            if process.poll() is not None or time.monotonic() >= until: raise ValueError('recovery_service_not_ready')
            time.sleep(0.02)
        # A stale endpoint can exist during startup; journal publication identifies the new controller.
        journal = directory / '.normalizer-state/owner.json'
        while time.monotonic() < until:
            if process.poll() is not None: raise ValueError('recovery_service_failed')
            if journal.exists() and json.loads(journal.read_text()).get('controller') == instance:
                try:
                    if json.loads(journal.read_text())['socket']['inode'] == endpoint.stat().st_ino:
                        return process, instance
                except (TypeError, FileNotFoundError): pass
            time.sleep(0.02)
        raise ValueError('new_service_not_published')
    def request():
        client = Client(endpoint, key, args.image); clients.append(client); return client
    def stop(process, number):
        os.kill(owned_child(process, 60050), number)
        code = process.wait(timeout=12)
        if number == signal.SIGTERM and code != 0: raise ValueError('unclean_termination')
    try:
        process, instance = start()
        if not request().wait(): raise ValueError('native_baseline_receipt_failed')
        cases.append({'name': 'baseline_managed_receipt', 'passed': True})
        client = request(); identifier, worker, watchdog = engine.freeze_python(instance, args.image, client)
        started = time.monotonic(); client.disconnect(); client.wait()
        while engine.inspect(identifier, instance, args.image) is not None:
            if time.monotonic() - started > 20: raise ValueError('disconnect_container_not_bounded')
            time.sleep(0.05)
        if client.valid or not request().wait(): raise ValueError('disconnect_became_receipt_or_broke_service')
        cases.append({'name': 'disconnect_active_parser', 'passed': True, 'cleanupSeconds': time.monotonic() - started})
        client = request(); identifier, worker, watchdog = engine.freeze_python(instance, args.image, client)
        stop(process, signal.SIGTERM); client.wait()
        if engine.inspect(identifier, instance, args.image) is not None or endpoint.exists(): raise ValueError('sigterm_left_owned_resources')
        cases.append({'name': 'sigterm_active_parser_cleanup', 'passed': True})
        process, instance = start()
        client = request(); identifier, worker, watchdog = engine.freeze_python(instance, args.image, client)
        started = time.monotonic(); stop(process, signal.SIGKILL); client.wait()
        while True:
            value = engine.inspect(identifier, instance, args.image)
            if value is None or not value['State']['Running']: break
            if time.monotonic() - started > 25: raise ValueError('independent_watchdog_did_not_stop_parser')
            time.sleep(0.05)
        if value is None or value['State']['ExitCode'] != 137: raise ValueError('watchdog_kill_not_observed')
        watchdog_seconds = time.monotonic() - started
        restart_started = time.monotonic()
        old_instance = instance; process, instance = start()
        if engine.inspect(identifier, old_instance, args.image) is not None or not request().wait(): raise ValueError('stale_socket_or_orphan_not_recovered')
        cases.append({'name': 'sigkill_watchdog_then_restart_reap', 'passed': True, 'watchdogSeconds': watchdog_seconds,
                      'restartAndReceiptSeconds': time.monotonic() - restart_started})
        client = request(); identifier, worker, watchdog = engine.freeze_python(instance, args.image, client)
        old_instance = instance; stop(process, signal.SIGKILL); client.wait(); started = time.monotonic()
        process, instance = start()
        if engine.inspect(identifier, old_instance, args.image) is not None or not request().wait(): raise ValueError('live_orphan_not_reaped')
        cases.append({'name': 'sigkill_immediate_restart_reaps_running_parser', 'passed': True, 'restartSeconds': time.monotonic() - started})
        stop(process, signal.SIGTERM)
        result['passed'] = True
    finally:
        for process in services:
            if process.poll() is None:
                stop(process, signal.SIGTERM)
        for client in clients: client.wait()
        for instance in instances:
            for item in engine.owned(instance):
                engine.inspect(item['Id'], instance, args.image)
                engine.call('/containers/' + item['Id'] + '?force=1', 'DELETE')
        result['remainingOwnedContainers'] = sum(len(engine.owned(instance)) for instance in instances)
        result['socketRemoved'] = not endpoint.exists()
        result['neighborsPreserved'] = lab.neighbors() == before
        (directory / 'key').unlink(missing_ok=True)
        lab.run('systemctl', 'stop', 'user@60050.service')
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
