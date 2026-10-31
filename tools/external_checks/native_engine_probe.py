"""Bounded owned-rootless Engine observation for native OS fault injection; never available to Host."""
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import time
from urllib.parse import quote


class EngineConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/run/user/60050/docker.sock')


class Engine:
    def call(self, path, method='GET'):
        connection = EngineConnection('localhost', timeout=5)
        try:
            connection.request(method, path)
            response = connection.getresponse(); data = response.read(1048577)
            if len(data) > 1048576 or response.status not in (200, 204, 404):
                raise ValueError('owned_engine_request_failed')
            return None if response.status == 404 else json.loads(data) if data else {}
        finally:
            connection.close()

    def owned(self, instance):
        filters = quote(json.dumps({'label': ['sikkerheit.external.controller=' + instance]}))
        return self.call('/containers/json?all=1&filters=' + filters)

    def inspect(self, identifier, instance, image):
        value = self.call('/containers/' + identifier + '/json')
        if value is not None and (value['Id'] != identifier or value['Config']['Image'] != image
                or value['Config']['Labels'].get('sikkerheit.external.controller') != instance
                or value['HostConfig']['NetworkMode'] != 'none' or value['HostConfig']['Privileged']):
            raise ValueError('foreign_container_refused')
        return value

    def freeze_python(self, instance, image, client):
        until = time.monotonic() + 5
        while time.monotonic() < until:
            for item in self.owned(instance):
                value = self.inspect(item['Id'], instance, image)
                if not value or not value['State']['Running']: continue
                watchdog = value['State']['Pid']
                try:
                    children = Path(f'/proc/{watchdog}/task/{watchdog}/children').read_text().split()
                    for child in children:
                        status = Path(f'/proc/{child}/status').read_text()
                        cgroup = Path(f'/proc/{child}/cgroup').read_text()
                        if value['Id'] not in cgroup or not any(line.startswith('Name:') and 'python' in line for line in status.splitlines()):
                            continue
                        # Do not pause the container/cgroup: PID 1 timeout must remain runnable.
                        descriptor = os.pidfd_open(int(child))
                        try: signal.pidfd_send_signal(descriptor, signal.SIGSTOP)
                        finally: os.close(descriptor)
                        acknowledged = time.monotonic() + 0.5
                        while True:
                            state = next(line.split()[1] for line in Path(f'/proc/{child}/status').read_text().splitlines() if line.startswith('State:'))
                            if state == 'T': break
                            if time.monotonic() >= acknowledged: raise ValueError('worker_not_stopped')
                            time.sleep(0.005)
                        return value['Id'], int(child), watchdog
                except (FileNotFoundError, ProcessLookupError):
                    continue
            if client.done.is_set(): raise ValueError('parser_completed_before_fault')
            time.sleep(0.005)
        raise ValueError('owned_parser_not_observed')


