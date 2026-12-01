"""Native SIGTERM/SIGKILL/watchdog/early-restart transport corpus on owned rootless containers only."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import quote
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_lab_bootstrap as lab
from native_engine_probe import Engine
from native_host_lab import owned_child

LABEL = 'sikkerheit.transport.owned'


class TransportEngine(Engine):
    def owned(self, instance):
        filters = quote(json.dumps({'label': [LABEL + '=' + instance]}))
        return self.call('/containers/json?all=1&filters=' + filters)

    def inspect(self, identifier, instance, image):
        value = self.call('/containers/' + identifier + '/json')
        if value is not None and (value['Id'] != identifier or value['Config']['Image'] != image
                or value['Config']['Labels'].get(LABEL) != instance or value['Config']['User'] != '65532:65532'
                or value['HostConfig']['NetworkMode'] != 'none' or value['HostConfig']['Privileged']
                or not value['HostConfig']['ReadonlyRootfs']):
            raise ValueError('foreign_transport_container_refused')
        return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--ssh-image', required=True)
    parser.add_argument('--tls-image', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    args = parser.parse_args()
    if os.getuid() != 0 or lab.owned()['uid'] != 60050 or not 1 <= args.attempt <= 99:
        raise ValueError('owned_native_lab_required')
    output = lab.STATE / f'transport-recovery-{args.attempt:02d}'
    output.mkdir(mode=0o700, exist_ok=False)
    before = lab.neighbors()
    (output / 'neighbors-before.json').write_text(json.dumps(before, indent=2) + '\n')
    root = lab.HOME_DIRECTORY / f'transport-recovery-{args.attempt:02d}'
    root.mkdir(mode=0o700, exist_ok=False); os.chown(root, 60050, 60050)
    engine = TransportEngine(); processes = []; instances = []; cases = []; handles = []
    environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
        'DOCKER_HOST': 'unix:///run/user/60050/docker.sock', 'XDG_RUNTIME_DIR': '/run/user/60050',
        'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/60050/bus'}
    result = {'passed': False, 'qualificationOnly': True, 'cases': cases,
              'productionPersistentAuthorityQualified': False}
    def start(directory, image, mode):
        instance = uuid.uuid4().hex; instances.append((instance, image))
        stdout = (output / (instance + '.stdout')).open('wb'); handles.append(stdout)
        stderr = (output / (instance + '.stderr')).open('wb'); handles.append(stderr)
        process = subprocess.Popen(['runuser', '-u', lab.USER, '--', 'python3', '-I',
            str(args.runtime / 'transport_recovery_driver.py'), '--mode', mode, '--directory', str(directory),
            '--image', image, '--instance', instance, '--kind', 'tls' if image == args.tls_image else 'ssh'],
            env=environment, stdout=stdout, stderr=stderr)
        processes.append(process)
        return process, instance
    def stop(process, number):
        descriptor = os.pidfd_open(owned_child(process, 60050))
        try: signal.pidfd_send_signal(descriptor, number)
        finally: os.close(descriptor)
        code = process.wait(timeout=15)
        if number == signal.SIGTERM and code != 0: raise ValueError('unclean_transport_sigterm')
    def complete(process):
        if process.wait(timeout=15) != 0: raise ValueError('transport_driver_failed')
    def frozen(directory, image):
        process, instance = start(directory, image, 'fault')
        client = type('Pending', (), {'done': threading.Event()})()
        identifier, child, watchdog = engine.freeze_python(instance, image, client)
        return process, instance, identifier, child, watchdog
    def case(name, **details):
        cases.append({'name': name, 'passed': True, **details})
        print(json.dumps(cases[-1]), flush=True)
    try:
        lab.finish(before)
        directory = root / 'ssh'; directory.mkdir(mode=0o700); os.chown(directory, 60050, 60050)
        p, instance = start(directory, args.ssh_image, 'baseline'); complete(p)
        if not (directory / ('result-' + instance + '.json')).exists(): raise ValueError('baseline_result_missing')
        case('durable_ownership_normal_completion')

        p, instance, cid, _, _ = frozen(directory, args.ssh_image)
        started = time.monotonic(); stop(p, signal.SIGTERM)
        if engine.inspect(cid, instance, args.ssh_image) is not None or (directory / 'b.sock').exists():
            raise ValueError('sigterm_transport_or_socket_remaining')
        case('sigterm_frozen_worker_cleanup', seconds=time.monotonic()-started)

        for tool, image, maximum in [('ssh', args.ssh_image, 42), ('tls', args.tls_image, 102)]:
            if tool == 'tls':
                directory = root / tool; directory.mkdir(mode=0o700); os.chown(directory, 60050, 60050)
            p, instance, cid, worker, watchdog = frozen(directory, image)
            started = time.monotonic(); stop(p, signal.SIGKILL)
            while True:
                value = engine.inspect(cid, instance, image)
                if value is None: raise ValueError('orphan_disappeared_without_recovery')
                if not value['State']['Running']: break
                if time.monotonic()-started > maximum: raise ValueError('independent_transport_watchdog_failed')
                time.sleep(0.1)
            if value['State']['ExitCode'] != 137 or value['State']['OOMKilled']:
                raise ValueError('watchdog_kill_not_observed')
            elapsed = time.monotonic()-started
            recovery, _ = start(directory, image, 'recover'); complete(recovery)
            if engine.inspect(cid, instance, image) is not None or (directory / 'b.sock').exists():
                raise ValueError('stopped_transport_or_socket_not_reaped')
            if (directory / ('result-' + instance + '.json')).exists(): raise ValueError('fault_created_success_receipt')
            case(tool + '_sigkill_independent_watchdog_then_restart_reap', watchdogSeconds=elapsed,
                 workerPid=worker, watchdogPid=watchdog, observedExitCode=137, falseSuccessReceipt=False)

        directory = root / 'ssh'
        p, instance, cid, _, _ = frozen(directory, args.ssh_image)
        stop(p, signal.SIGKILL); started = time.monotonic()
        recovery, _ = start(directory, args.ssh_image, 'recover'); complete(recovery)
        if engine.inspect(cid, instance, args.ssh_image) is not None or (directory / 'b.sock').exists():
            raise ValueError('running_transport_or_socket_not_reaped')
        case('immediate_restart_reaps_running_frozen_worker', seconds=time.monotonic()-started)
        p, instance = start(directory, args.ssh_image, 'baseline'); complete(p)
        if not (directory / ('result-' + instance + '.json')).exists(): raise ValueError('post_recovery_result_missing')
        case('normal_execution_after_recovery')
        result['passed'] = True
    finally:
        for process in processes:
            if process.poll() is None: stop(process, signal.SIGTERM)
        for instance, image in instances:
            for item in engine.owned(instance):
                engine.inspect(item['Id'], instance, image)
                engine.call('/containers/' + item['Id'] + '?force=1', 'DELETE')
        result['remainingOwnedContainers'] = sum(len(engine.owned(instance)) for instance, _ in instances)
        result['socketsAbsent'] = all(not (d / 'b.sock').exists() for d in root.iterdir())
        after = lab.neighbors(); (output / 'neighbors-after.json').write_text(json.dumps(after, indent=2) + '\n')
        result['neighborsPreserved'] = len(before) if before == after else False
        lab.run('systemctl', 'stop', 'user@60050.service')
        result['rootlessManager'] = subprocess.run(['systemctl', 'is-active', 'user@60050.service'], capture_output=True, text=True).stdout.strip()
        for handle in handles: handle.close()
        (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    if not result['passed'] or result['remainingOwnedContainers'] or not result['socketsAbsent'] \
            or result['neighborsPreserved'] != len(before) or result['rootlessManager'] != 'inactive':
        raise ValueError('transport_recovery_not_qualified')
    print(json.dumps(result), flush=True)


if __name__ == '__main__': main()
