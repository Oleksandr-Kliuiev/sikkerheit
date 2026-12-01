"""Bounded TLS-transparent loopback bridge into an owned internal Docker network, without egress."""
import importlib.util
import ipaddress
from pathlib import Path
import socket
import subprocess
import threading

from resources import require

_spec = importlib.util.spec_from_file_location('runtime_stream', Path(__file__).resolve().parents[2] / 'external_checks/transport_tunnel/stream.py')
_stream = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_stream)


class Relay:
    def __init__(self, lab, postgres, host):
        self.lab, self.postgres, self.host = lab, postgres, host
        require(lab.containers[postgres]['image'] == lab.pg_image and lab.containers[host]['image'] == lab.host_image,
                'owned_relay_images_required')
        network = lab.network['name']
        require(network in lab.inspect(postgres)['NetworkSettings']['Networks'], 'same_owned_network_required')
        info = lab.inspect(host)
        self.address = info['NetworkSettings']['Networks'][network]['IPAddress']
        require(ipaddress.ip_address(self.address).is_private and not info['NetworkSettings']['Ports'].get('8443/tcp'),
                'internal_unpublished_host_required')
        self.stop = threading.Event(); self.children = []; self.lock = threading.Lock()
        self.active = self.accepted = self.peak = 0; self.phase = 'readiness'
        self.outcomes = dict(normalEof=0, readinessRetry=0, intentionalCancellation=0, peerDisconnect=0, unexpectedForwardingError=0)
        self.listener = socket.socket(); self.listener.bind(('127.0.0.1', 0)); self.listener.listen(4); self.listener.settimeout(.1)
        self.url = 'https://127.0.0.1:' + str(self.listener.getsockname()[1])
        self.server = threading.Thread(target=self.serve); self.server.start()

    def serve(self):
        while not self.stop.is_set():
            try: connection, _ = self.listener.accept()
            except socket.timeout: continue
            except OSError: return
            with self.lock:
                if self.active >= 2 or self.accepted >= 160:
                    connection.close(); continue
                self.active += 1; self.accepted += 1; self.peak = max(self.peak, self.active)
                self.children = [child for child in self.children if child.is_alive()]
            child = threading.Thread(target=self.handle, args=(connection,)); self.children.append(child); child.start()

    def handle(self, connection):
        process = left = right = None
        try:
            info = self.lab.inspect(self.host)
            require(info['NetworkSettings']['Networks'][self.lab.network['name']]['IPAddress'] == self.address,
                    'owned_host_ip_changed')
            self.lab.inspect(self.postgres)
            left, right = socket.socketpair()
            process = subprocess.Popen(['docker', '--context', 'desktop-linux', 'exec', '--interactive', '--user', '65534:65534',
                self.postgres, '/bin/busybox', 'nc', '-w', '10', self.address, '8443'],
                stdin=right, stdout=right, stderr=subprocess.DEVNULL, start_new_session=True)
            right.close(); right = None
            used = 0
            def check():
                if self.stop.is_set(): raise OSError('owned_relay_stopped')
            def consume(amount):
                nonlocal used
                used += amount
                require(used <= 4*1024*1024, 'owned_relay_byte_limit')
            with connection: _stream.forward(connection, left, check=check, consume=consume, idle_seconds=15)
            with self.lock: self.outcomes['normalEof'] += 1
        except Exception as error:
            with self.lock:
                outcome = 'intentionalCancellation' if self.stop.is_set() or self.phase == 'shutdown' else 'readinessRetry' \
                    if self.phase == 'readiness' else 'peerDisconnect' if isinstance(error, (BrokenPipeError, ConnectionResetError)) \
                    else 'unexpectedForwardingError'
                self.outcomes[outcome] += 1
        finally:
            connection.close()
            for sock in (left, right):
                if sock is not None: sock.close()
            if process is not None:
                try: process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    try: process.wait(timeout=2)
                    except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=2)
            with self.lock: self.active -= 1

    def set_phase(self, phase):
        require(phase in ('readiness', 'business', 'shutdown'), 'closed_relay_phase_required')
        with self.lock: self.phase = phase

    def close(self):
        self.stop.set(); self.listener.close(); self.server.join(timeout=2)
        for child in tuple(self.children): child.join(timeout=8)
        require(not self.server.is_alive() and all(not child.is_alive() for child in self.children) and self.active == 0,
                'owned_relay_cleanup_unconfirmed')
        require(self.outcomes['unexpectedForwardingError'] == 0, 'unexpected_relay_forwarding_error')
        return {'loopbackOnly': True, 'internalDockerTarget': True, 'tlsTerminatedOnlyByHost': True,
                'acceptedConnections': self.accepted, 'peakConnections': self.peak, 'activeAfterCleanup': self.active,
                'streamOutcomes': self.outcomes, 'businessHttpStatusesValidatedByCaller': True}
