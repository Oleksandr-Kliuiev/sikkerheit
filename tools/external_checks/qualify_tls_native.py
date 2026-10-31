"""Own temporary TLS/STARTTLS fixtures -> existing rootless lab; no tenant or external service access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time

import native_lab_bootstrap as lab
from tls_fixtures import TlsFixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-archive', type=Path, required=True)
    parser.add_argument('--archive-sha256', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--cases', choices=('all', 'modern', 'followup'), default='all')
    args = parser.parse_args()
    if os.getuid() != 0 or lab.owned()['uid'] != 60050 or not 1 <= args.attempt <= 99:
        raise ValueError('owned_root_lab_required')
    if hashlib.sha256(args.image_archive.read_bytes()).hexdigest() != args.archive_sha256:
        raise ValueError('exact_tls_image_archive_required')
    args.image_archive.chmod(0o644)  # Verified public tool image, inside the private owned lab home.
    state = lab.STATE / f'tls-native-{args.attempt:02d}'; state.mkdir(mode=0o700)
    home = lab.HOME_DIRECTORY / f'tls-native-{args.attempt:02d}'; home.mkdir(mode=0o700); os.chown(home, 60050, 60050)
    tools = Path(__file__).resolve().parent
    before = lab.neighbors()
    (state / 'neighbors-before.json').write_text(json.dumps(before, indent=2) + '\n')
    historical = json.loads((lab.STATE / 'neighbors-before.json').read_text())
    (state / 'historical-neighbor-delta.json').write_text(json.dumps(
        {'historicalBaselineChangedBeforeRun': before != historical,
         'historical': historical, 'observedBeforeRun': before}, indent=2) + '\n')
    results = []
    try:
        lab.finish(expected_neighbors=before)
        lab.as_user(60050, 'docker', 'load', '--input', str(args.image_archive), timeout=120)
        identity = json.loads(lab.as_user(60050, 'docker', 'image', 'inspect', '--format',
            '{"id":{{json .Id}},"architecture":{{json .Architecture}},"user":{{json .Config.User}}}', args.image))
        if identity != {'id': args.image, 'architecture': 'amd64', 'user': '65532:65532'}:
            raise ValueError('native_tls_image_mismatch')
        cases = [('modern', 'tls')] if args.cases == 'modern' else \
            [('modern', 'https'), ('modern', 'imap_starttls')] if args.cases == 'followup' else \
            [(mode, 'tls') for mode in ('modern', 'weak', 'mismatch', 'expired', 'untrusted')] \
            + [('modern', 'smtp_starttls'), ('modern', 'imap_starttls')]
        for mode, service in cases:
            name = mode + '-' + service
            began = time.monotonic()
            with TlsFixture(state / name, mode, service) as fixture:
                ca = home / (name + '-ca.pem'); ca.write_bytes(fixture.ca.read_bytes()); ca.chmod(0o644)
                output = home / name
                command = ['runuser', '-u', lab.USER, '--', '/usr/bin/python3', '-B', str(tools / 'native_tls_probe.py'),
                           '--image', args.image, '--port', str(fixture.port), '--service', service, '--output', str(output)]
                if mode != 'untrusted': command += ['--fixture-ca', str(ca)]
                env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
                       'XDG_RUNTIME_DIR': '/run/user/60050', 'DOCKER_HOST': 'unix:///run/user/60050/docker.sock'}
                with (state / (name + '.log')).open('wb') as log:
                    child = subprocess.Popen(command, stdout=log, stderr=log, env=env, start_new_session=True)
                    try:
                        until = time.monotonic() + 10
                        while not (output / 'ready.json').exists():
                            if child.poll() is not None or time.monotonic() >= until: raise ValueError('tls_broker_not_ready')
                            time.sleep(.02)
                        negative = ('import socket,sys\ns=socket.socket(socket.AF_UNIX)\ntry: s.connect(sys.argv[1])\n'
                                    'except PermissionError: sys.exit(0)\nsys.exit(1)\n')
                        subprocess.run(['runuser', '-u', 'nobody', '--', '/usr/bin/python3', '-I', '-c', negative,
                                        str(output / 'b.sock')], check=True, capture_output=True, timeout=3)
                        if child.wait(timeout=110) != 0: raise ValueError('native_tls_' + name + '_failed')
                    finally:
                        if child.poll() is None:
                            os.killpg(child.pid, signal.SIGTERM)
                            try: child.wait(timeout=5)
                            except subprocess.TimeoutExpired: os.killpg(child.pid, signal.SIGKILL); child.wait(timeout=5)
                result = json.loads((output / 'result.json').read_text())
                checks = {row['checkId']: row for row in result['container']['result']['checks']}
                expected = fixture.expectation()
                if not all(row['status'] == 'observed' for row in checks.values()): raise ValueError('tls_coverage_incomplete')
                if checks['certificate_chain']['facts']['trusted'] != expected['chainTrusted'] \
                        or checks['certificate_hostname']['facts']['matches'] != expected['hostnameMatches'] \
                        or checks['certificate_expiry']['facts']['notAfter'] != expected['notAfter'] \
                        or checks['tls_protocols']['facts'] != expected['protocols']:
                    raise ValueError('native_tls_reference_mismatch')
                weak = checks['tls_ciphers']['facts']['weakCipherCount']
                if mode == 'weak' and weak < 1 or mode != 'weak' and weak != 0: raise ValueError('tls_cipher_reference_mismatch')
                value = {'passed': True, 'case': name, 'seconds': time.monotonic() - began,
                         'expectation': expected, 'sniObserved': 'tls-lab.example' in fixture.server_names,
                         'connections': fixture.connections, 'counts': result['counts'], 'weakCipherCount': weak}
                if not value['sniObserved']: raise ValueError('original_sni_not_observed')
                (state / (name + '-result.json')).write_text(json.dumps(value, indent=2) + '\n')
                results.append(value); print(json.dumps({'passed': True, 'case': name}), flush=True)
            if any((state / name / key).exists() for key in ('ca.key', 'leaf.key', 'no-sni.key')):
                raise ValueError('tls_fixture_private_key_remaining')
        (state / 'result.json').write_text(json.dumps({'passed': True, 'image': args.image, 'cases': results,
            'neighborsPreserved': len(before), 'productionDeploymentChanged': False,
            'productionPersistentAuthorityQualified': False}, indent=2) + '\n')
    finally:
        lab.run('systemctl', 'stop', 'user@60050.service')
        (state / 'neighbors-after.json').write_text(json.dumps(lab.neighbors(), indent=2) + '\n')
        if lab.neighbors() != before: raise ValueError('neighbor_baseline_changed')
    print(json.dumps({'passed': True, 'nativeTlsCases': len(results), 'neighborsPreserved': len(before)}))


if __name__ == '__main__': main()
