"""Compose native rootless tunnel probes with own SSH fixtures; touch only the existing owned lab."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time

import native_lab_bootstrap as lab
from qualify_ssh_loopback import fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-archive', type=Path, required=True)
    parser.add_argument('--archive-sha256', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    args = parser.parse_args()
    if os.getuid() != 0 or lab.owned()['uid'] != 60050 or not 1 <= args.attempt <= 99:
        raise ValueError('owned_root_lab_required')
    if hashlib.sha256(args.image_archive.read_bytes()).hexdigest() != args.archive_sha256:
        raise ValueError('transport_image_archive_changed')
    state = lab.STATE / f'transport-tunnel-{args.attempt:02d}'
    state.mkdir(mode=0o700)
    home = lab.HOME_DIRECTORY / f'transport-tunnel-{args.attempt:02d}'
    home.mkdir(mode=0o700); os.chown(home, lab.LAB_ID, lab.LAB_ID)
    tools = Path(__file__).resolve().parent
    before = lab.neighbors()
    results = {}
    try:
        lab.finish()
        lab.as_user(lab.LAB_ID, 'docker', 'load', '--input', str(args.image_archive), timeout=120)
        identity = json.loads(lab.as_user(lab.LAB_ID, 'docker', 'image', 'inspect', '--format',
            '{"id":{{json .Id}},"architecture":{{json .Architecture}},"user":{{json .Config.User}}}', args.image))
        if identity != {'id': args.image, 'architecture': 'amd64', 'user': '65532:65532'}:
            raise ValueError('native_transport_image_mismatch')
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
               'XDG_RUNTIME_DIR': '/run/user/60050', 'DOCKER_HOST': 'unix:///run/user/60050/docker.sock'}
        def probe(mode, port=None, name=None):
            name = name or mode
            output = home / name
            command = ['runuser', '-u', lab.USER, '--', '/usr/bin/python3', '-B',
                       str(tools / 'native_transport_probe.py'), '--mode', mode,
                       '--image', args.image, '--output', str(output)]
            if port: command += ['--port', str(port)]
            with (state / (name + '.log')).open('wb') as log:
                child = subprocess.Popen(command, stdout=log, stderr=log, env=env, start_new_session=True)
                try:
                    until = time.monotonic() + 8
                    while not (output / 'ready.json').exists():
                        if child.poll() is not None or time.monotonic() >= until:
                            raise ValueError('broker_checkpoint_not_ready')
                        time.sleep(0.02)
                    socket_path = output / 'b.sock'
                    if not socket_path.is_socket() or child.poll() is not None:
                        raise ValueError('live_broker_required')
                    negative = ('import socket,sys\ns=socket.socket(socket.AF_UNIX)\n'
                                'try: s.connect(sys.argv[1])\n'
                                'except PermissionError: sys.exit(0)\n'
                                'sys.exit(1)\n')
                    subprocess.run(['runuser', '-u', 'nobody', '--', '/usr/bin/python3', '-I', '-c', negative,
                                    str(socket_path)], capture_output=True, check=True, timeout=3)
                    if child.wait(timeout=40) != 0: raise ValueError('native_transport_' + name + '_failed')
                finally:
                    if child.poll() is None:
                        # Own process group includes the runuser child and its Docker client, not the daemon.
                        os.killpg(child.pid, signal.SIGTERM)
                        try: child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            os.killpg(child.pid, signal.SIGKILL); child.wait(timeout=5)
            result = json.loads((output / 'result.json').read_text())
            if not result['passed']: raise ValueError('native_transport_not_passed')
            result['otherHostUidDenied'] = True
            results[name] = result
            return result['container']['result']
        for mode in ('echo', 'budget', 'byte', 'revoke', 'deadline'): probe(mode)
        def audit(kind, port):
            return probe('ssh', port, kind)
        for kind in ('weak', 'current'):
            fixture(kind, state / ('sshd-' + kind), None, None, auditor=audit)
        # Same 14 socket tests on native Linux; no Docker or third-party service calls in the tests.
        with (state / 'native-unit.log').open('wb') as log:
            subprocess.run(['runuser', '-u', lab.USER, '--', '/usr/bin/python3', '-B', '-m', 'unittest',
                            'discover', '-s', str(tools / 'tests'), '-p', 'test_transport_tunnel.py', '-v'],
                           cwd=tools, stdout=log, stderr=log, env=env, check=True, timeout=15)
        if lab.as_user(lab.LAB_ID, 'docker', 'ps', '-aq', '--filter', 'label=sikkerheit.transport.owned'):
            raise ValueError('transport_containers_remaining')
        (state / 'result.json').write_text(json.dumps({'passed': True, 'image': args.image, 'cases': list(results),
            'nativeUnitCases': 14, 'separateOtherHostUidDenied': True, 'neighborsPreserved': len(before),
            'productionDeploymentChanged': False, 'productionPersistentAuthorityQualified': False}, indent=2) + '\n')
    finally:
        lab.run('systemctl', 'stop', 'user@60050.service')
        if lab.neighbors() != before: raise ValueError('neighbor_baseline_changed')
    print(json.dumps({'passed': True, 'nativeContainerCases': len(results), 'nativeUnitCases': 14,
                      'neighborsPreserved': len(before), 'rootlessManagerStopped': True}))


if __name__ == '__main__':
    main()
