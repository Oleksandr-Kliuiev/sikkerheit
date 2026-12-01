"""Root-only disposable loopback SSH fixtures. No production runner or external service scans."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import socket
import subprocess
import time

from transport_adapter.ssh import arguments, normalize
from transport_adapter.protocol import InvalidTransportOutput

EXPECTED_WHEEL = '3dad48d4678e0de31f6332cc7674f9d7dd1805f86babf3796f41c2fd879cb812'
STATE_ROOT = Path('/var/lib/sikkerheit-scanlab-state')
INSTALL_ROOT = Path('/opt/sikkerheit-transport-qualification')
LAUNCHER = '''import sys
sys.path.insert(0, sys.argv.pop(1))
from ssh_audit.dheat import DHEat
def forbidden(*args, **kwargs):
    raise RuntimeError('stress_or_rate_probe_forbidden')
DHEat.run = forbidden
DHEat.dh_rate_test = forbidden
from ssh_audit.ssh_audit import main
sys.exit(main())
'''


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def run(argv, timeout=15):
    return subprocess.run(argv, check=True, capture_output=True, timeout=timeout,
                          env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})


def fresh_port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


def stop(child):
    if child.poll() is None:
        os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=5)


def fixture(kind, directory, wheel, launcher, auditor=None):
    directory.mkdir(mode=0o700)
    port = fresh_port()
    key_type = 'rsa' if kind == 'weak' else 'ed25519'
    key = directory / 'host-key'
    keygen = ['/usr/bin/ssh-keygen', '-q', '-t', key_type, '-N', '', '-f', str(key)]
    if key_type == 'rsa': keygen += ['-b', '2048']
    child = None
    try:
        run(keygen)
        # Only this new process reads the private key. Nobody cannot read this directory.
        settings = [f'Port {port}', 'ListenAddress 127.0.0.1', f'HostKey {key}',
                    f'PidFile {directory / "sshd.pid"}', 'PasswordAuthentication no',
                    'KbdInteractiveAuthentication no', 'PubkeyAuthentication no',
                    'PermitRootLogin no', 'AllowUsers sikkerheit-nonexistent-fixture-user',
                    'UsePAM no', 'LoginGraceTime 10', 'MaxStartups 2:30:4', 'LogLevel ERROR']
        if kind == 'weak':
            settings += ['KexAlgorithms diffie-hellman-group14-sha1', 'HostKeyAlgorithms ssh-rsa',
                         'Ciphers aes128-cbc', 'MACs hmac-sha1']
        else:
            settings += ['KexAlgorithms mlkem768x25519-sha256', 'HostKeyAlgorithms ssh-ed25519',
                         'Ciphers aes128-gcm@openssh.com', 'MACs hmac-sha2-256-etm@openssh.com']
        config = directory / 'sshd_config'
        config.write_text('\n'.join(settings) + '\n'); config.chmod(0o600)
        run(['/usr/sbin/sshd', '-t', '-f', str(config)])
        with (directory / 'sshd.log').open('wb') as errors:
            child = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', str(config)],
                                     stdout=subprocess.DEVNULL, stderr=errors, start_new_session=True,
                                     env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
            until = time.monotonic() + 5
            while True:
                if child.poll() is not None or time.monotonic() >= until:
                    raise ValueError('own_loopback_sshd_not_ready')
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=0.2): break
                except ConnectionError: time.sleep(0.05)
            if auditor is None:
                argv = ['/usr/sbin/runuser', '-u', 'nobody', '--', '/usr/bin/python3', '-I', '-B',
                        str(launcher), str(wheel), *arguments('127.0.0.1', port)]
                measured = subprocess.run(argv, capture_output=True, timeout=30, preexec_fn=limits,
                                          env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
                if len(measured.stdout) > 1048576 or len(measured.stderr) > 65536:
                    raise ValueError('fixture_output_limit')
                (directory / 'raw.json').write_bytes(measured.stdout)
                (directory / 'scanner-stderr.log').write_bytes(measured.stderr)
                row = normalize(measured.stdout, '127.0.0.1', port, measured.returncode)
                exit_code = measured.returncode
            else:
                # Root-only qualification callback composes the same fixture with the network-none runner.
                measured = auditor(kind, port)
                row, exit_code = measured['check'], measured['scannerExitCode']
            if kind == 'weak':
                if row['facts']['weakAlgorithmCount'] < 3 or row['facts']['hostKeyMinimumBits'] != 2048:
                    raise ValueError('weak_fixture_not_detected')
                # Independent local key evidence, no banner/version-based vulnerability claim.
                bits = int(run(['/usr/bin/ssh-keygen', '-lf', str(key) + '.pub']).stdout.split()[0])
                if bits != row['facts']['hostKeyMinimumBits']: raise ValueError('key_bits_mismatch')
            elif row['facts'] != {'weakAlgorithmCount': 0, 'hostKeyMinimumBits': None}:
                raise ValueError('current_fixture_not_distinguished')
            result = {'passed': True, 'fixture': kind, 'loopbackOnly': True, 'exitCode': exit_code,
                      'stressAndRateMethodsGuarded': True,
                      'fixedArguments': arguments('127.0.0.1', port if auditor is None else 2200),
                      'transport': 'direct_loopback' if auditor is None else 'network_none_unix_broker',
                      'normalized': row, 'hostKeyBitsIndependentlyCompared': kind == 'weak'}
            (directory / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
            return result
    finally:
        if child is not None: stop(child)
        for p in (key, Path(str(key) + '.pub')): p.unlink(missing_ok=True)
        # Do not remove a different listener. A remaining listener fails qualification.
        with socket.socket() as check:
            check.settimeout(0.2)
            if check.connect_ex(('127.0.0.1', port)) == 0:
                raise ValueError('fixture_listener_still_running')


def failed_connection(kind, directory, wheel, launcher):
    directory.mkdir(mode=0o700)
    child = None
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    port = listener.getsockname()[1]
    try:
        if kind == 'no-banner':
            listener.listen(1)
            # Own inherited loopback socket; no banner until scanner's real three-second read timeout.
            code = ('import socket,sys,time; s=socket.socket(fileno=int(sys.argv[1])); '
                    'c,a=s.accept(); time.sleep(8); c.close()')
            child = subprocess.Popen(['/usr/bin/python3', '-I', '-c', code, str(listener.fileno())],
                                     pass_fds=(listener.fileno(),), start_new_session=True,
                                     user=65534, group=65534, extra_groups=(),
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        listener.close()
        argv = ['/usr/sbin/runuser', '-u', 'nobody', '--', '/usr/bin/python3', '-I', '-B',
                str(launcher), str(wheel), *arguments('127.0.0.1', port)]
        began = time.monotonic()
        measured = subprocess.run(argv, capture_output=True, timeout=10, preexec_fn=limits,
                                  env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
        elapsed = time.monotonic() - began
        if measured.returncode != 1 or len(measured.stdout) > 1048576 or len(measured.stderr) > 65536:
            raise ValueError('connection_failure_not_reported')
        try:
            normalize(measured.stdout, '127.0.0.1', port, measured.returncode)
        except InvalidTransportOutput:
            pass
        else:
            raise ValueError('failed_connection_became_observed')
        if kind == 'no-banner' and not 2.5 <= elapsed < 10:
            raise ValueError('real_read_timeout_not_observed')
        (directory / 'raw.json').write_bytes(measured.stdout)
        result = {'passed': True, 'fixture': kind, 'loopbackOnly': True,
                  'exitCode': measured.returncode, 'durationSeconds': elapsed,
                  'observedResultRejected': True, 'stressAndRateMethodsGuarded': True,
                  'fixedArguments': arguments('127.0.0.1', port)}
        (directory / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        return result
    finally:
        listener.close()
        if child is not None: stop(child)
        with socket.socket() as check:
            check.settimeout(0.2)
            if check.connect_ex(('127.0.0.1', port)) == 0:
                raise ValueError('failure_fixture_listener_still_running')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wheel', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    args = parser.parse_args()
    if os.getuid() != 0 or not 1 <= args.attempt <= 99 or not STATE_ROOT.is_dir():
        raise ValueError('owned_root_lab_required')
    if args.expected_sha256 != EXPECTED_WHEEL or args.wheel.is_symlink() \
            or hashlib.sha256(args.wheel.read_bytes()).hexdigest() != EXPECTED_WHEEL:
        raise ValueError('exact_ssh_audit_wheel_required')
    state = STATE_ROOT / f'ssh-loopback-{args.attempt:02d}'
    state.mkdir(mode=0o700)
    install = INSTALL_ROOT / f'{EXPECTED_WHEEL}-{args.attempt:02d}'
    install.mkdir(mode=0o755, parents=True, exist_ok=False); install.chmod(0o755)
    wheel = install / 'ssh_audit-3.9.0-py3-none-any.whl'
    wheel.write_bytes(args.wheel.read_bytes()); wheel.chmod(0o644)
    launcher = install / 'audit.py'; launcher.write_text(LAUNCHER); launcher.chmod(0o644)
    results = [fixture(kind, state / kind, wheel, launcher) for kind in ('weak', 'current')]
    results += [failed_connection(kind, state / kind, wheel, launcher) for kind in ('refused', 'no-banner')]
    outcome = {'passed': True, 'toolVersion': '3.9.0', 'wheelSha256': EXPECTED_WHEEL,
               'cases': results, 'privateHostKeysRemoved': True, 'ownListenersStopped': True,
               'productionRunnerEgressQualified': False, 'productionDeploymentChanged': False}
    (state / 'result.json').write_text(json.dumps(outcome, indent=2) + '\n')
    print(json.dumps(outcome))


if __name__ == '__main__':
    main()
