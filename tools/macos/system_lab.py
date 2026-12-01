#!/usr/bin/env python3
"""Owner-approved native PKG lifecycle test. Run locally as root; never enrolls or calls an external service."""
import argparse
import hashlib
import json
import os
import plistlib
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
BASE = Path('/Library/Application Support/Sikkerheit/Agent')
DATA = BASE / 'data'
BINARY = BASE / 'bin/Sikkerheit.Agent'
LABEL = 'no.vardahei.sikkerheit.agent'
PLIST = Path('/Library/LaunchDaemons') / (LABEL + '.plist')
UI = Path('/Applications/Sikkerheit.app')
UI_STARTUP = Path('/Library/LaunchAgents/no.vardahei.sikkerheit.desktop.plist')


def run(arguments, **kwargs):
    return subprocess.run([str(v) for v in arguments], check=True, capture_output=True, text=True, timeout=120, **kwargs).stdout


def pid():
    result = subprocess.run(['/bin/launchctl', 'print', 'system/' + LABEL], capture_output=True, text=True)
    match = re.search(r'^\s*pid = ([0-9]+)$', result.stdout, re.M)
    return int(match.group(1)) if match else None


def wait_running(previous=None):
    until = time.monotonic() + 95
    while time.monotonic() < until:
        current = pid()
        if current and current != previous and (DATA / 'installation.id').is_file():
            time.sleep(2)
            if pid() == current:
                return current
        time.sleep(1)
    raise RuntimeError('launchd did not establish a stable service process')


def verified_package(path):
    path = path.resolve(strict=True)
    metadata = json.loads(path.with_suffix('.pkg.json').read_text())
    if metadata.get('runtime') != 'osx-arm64' or hashlib.sha256(path.read_bytes()).hexdigest() != metadata['sha256']:
        raise RuntimeError('Candidate hash or architecture mismatch')
    return path


def snapshot():
    with sqlite3.connect(DATA / 'agent.db') as connection:
        batch = connection.execute('select scan_id, sequence, body from batch order by sequence').fetchall()
    return (DATA / 'installation.id').read_bytes(), batch


def payload_hashes(directory):
    return {str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in directory.rglob('*') if path.is_file()}


def assert_payload_matches(actual, expected, operator_hash=None):
    """Compare all package files while independently pinning an operator-owned config."""
    actual = dict(actual)
    expected = dict(expected)
    if operator_hash is not None:
        found = actual.pop('appsettings.json', None)
        if found is None:
            raise RuntimeError('Operator configuration missing')
        if found != operator_hash:
            raise RuntimeError('Operator configuration changed')
        # Older baseline packages may include this path; verify the operator bytes, not package defaults.
        expected.pop('appsettings.json', None)
    if actual != expected:
        # File names only (no contents) so a failed run says which files differ.
        names = sorted(k for k in actual.keys() | expected.keys() if actual.get(k) != expected.get(k))
        raise RuntimeError('Installed payload differs from verified package: ' + ', '.join(names))


def package_payload(package):
    with tempfile.TemporaryDirectory(prefix='sikkerheit-lifecycle-') as temporary:
        expanded = Path(temporary) / 'expanded'
        run(['/usr/sbin/pkgutil', '--expand-full', package, expanded])
        payloads = list(expanded.glob('**/Payload/Library/Application Support/Sikkerheit/Agent/bin'))
        if len(payloads) != 1:
            raise RuntimeError('Exactly one agent component required')
        return payload_hashes(payloads[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--upgrade', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--transport-probe', type=Path)
    parser.add_argument('--dotnet', type=Path)
    parser.add_argument('--verify-operator-config', action='store_true', help='Seed synthetic operator settings and check byte preservation on upgrade and rollback')
    args = parser.parse_args()
    if bool(args.transport_probe) != bool(args.dotnet):
        parser.error('--transport-probe and --dotnet must be supplied together')
    if os.geteuid() != 0:
        raise SystemExit('Run from the owner-approved local sudo launcher')
    baseline, upgrade = verified_package(args.baseline), verified_package(args.upgrade)
    metadata = {p: json.loads(p.with_suffix('.pkg.json').read_text()) for p in (baseline, upgrade)}
    expected = {p: package_payload(p) for p in (baseline, upgrade)}
    if not all(expected.values()):
        raise SystemExit('Empty package payload')
    if any(path.exists() or path.is_symlink() for path in (BASE, PLIST, UI, UI_STARTUP)) or pid():
        raise SystemExit('Existing installation or desktop component detected. Refusing to modify it.')
    for receipt in (LABEL, 'no.vardahei.sikkerheit.desktop'):
        if subprocess.run(['/usr/sbin/pkgutil', '--pkg-info', receipt], capture_output=True).returncode == 0:
            raise SystemExit('Existing package receipt detected. Refusing to modify it.')
    if args.output.exists() or args.output.is_symlink():
        raise SystemExit('Output already exists')
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    identifier = str(uuid.uuid4())
    checks = []
    result = {'passed': False, 'checks': checks, 'networkEnrollment': False,
              'verifyOperatorConfig': args.verify_operator_config,
              'baselineVersion': metadata[baseline]['version'], 'upgradeVersion': metadata[upgrade]['version'],
              'baselineSha256': hashlib.sha256(baseline.read_bytes()).hexdigest(),
              'upgradeSha256': hashlib.sha256(upgrade.read_bytes()).hexdigest()}
    installed = False
    operator_hash = None
    lifecycle = False
    lifecycle_id = str(uuid.uuid4())
    proof = args.output / "keychain-lifecycle-proof.json"
    def verify_installed(package, stage, pin_operator_config=True):
        assert_payload_matches(payload_hashes(BASE / 'bin'), expected[package], operator_hash if pin_operator_config else None)
        receipt = plistlib.loads(run(['/usr/sbin/pkgutil', '--pkg-info-plist', LABEL]).encode())
        if receipt['pkg-version'] != metadata[package]['version']:
            raise RuntimeError('Installed receipt version mismatch')
        checks.append(stage + '_payload_receipt_verified')
        if args.transport_probe:
            policy = json.loads(run([args.dotnet, args.transport_probe, '--transport-policy-probe', BASE / 'bin']))
            if not policy['passed']:
                raise RuntimeError('Installed transport policy differs')
            checks.append(stage + '_tls12_minimum_os_trust_verified')
    try:
        installed = True  # Even a partially failed installer is owned by this lab.
        run(['/usr/sbin/installer', '-pkg', baseline, '-target', '/'])
        wait_running()
        checks.append('pkg_install_launchd')
        verify_installed(baseline, 'install')
        if args.verify_operator_config:
            config = BASE / 'bin/appsettings.json'
            if config.is_symlink() or (config.exists() and not config.is_file()):
                raise RuntimeError('Unsafe operator configuration path')
            synthetic = json.dumps({'Agent': {'ServerUrl': metadata[baseline]['server'],
                'Proxy': 'http://127.0.0.1:9', 'SyntheticOperatorMarker': identifier}}, sort_keys=True).encode() + b'\n'
            config.write_bytes(synthetic)
            config.chmod(0o600)
            operator_hash = hashlib.sha256(synthetic).hexdigest()
            checks.append('synthetic_operator_config_seeded')
        first_pid = pid()
        second = subprocess.run([str(BINARY)], capture_output=True, timeout=15)
        if second.returncode == 0 or pid() != first_pid:
            raise RuntimeError('Second service instance was not rejected safely')
        checks.append('single_instance_guard')
        if stat.S_IMODE(DATA.stat().st_mode) != 0o700 or DATA.stat().st_uid != 0:
            raise RuntimeError('Private data directory permissions differ')
        for path in DATA.iterdir():
            if path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o600 or path.stat().st_uid != 0:
                raise RuntimeError('Unsafe data file permissions')
        checks.append('root_0700_0600')
        keychain = json.loads(run([BINARY, '--system-keychain-self-test', identifier]))
        if not keychain['passed'] or not keychain['systemKeychain']:
            raise RuntimeError('System Keychain self-test did not pass')
        (args.output / 'system-keychain.json').write_text(json.dumps(keychain, indent=2))
        checks.append('system_keychain_signature_encryption_cleanup')
        run([BINARY, '--collect', args.output / 'root-collection.json'])
        checks.append('root_native_collect')
        lifecycle = True
        run([BINARY, '--system-keychain-lifecycle', 'create', lifecycle_id, proof])
        run([BINARY, '--system-keychain-lifecycle', 'verify', lifecycle_id, proof])
        checks.append('persistent_system_keychain_created_verified')
        # Synthetic buffered item, no registration key and no live customer state.
        body = (ROOT / 'development-package/examples/scan-batch-macos.json').read_bytes()
        with sqlite3.connect(DATA / 'agent.db') as connection:
            connection.execute('insert into batch(scan_id,sequence,completed_at,body,bytes) values(?,?,?,?,?)',
                (identifier, 1, '2026-10-19T00:00:00Z', body, len(body)))
        original = snapshot()
        old = pid()
        os.kill(old, 9)
        wait_running(old)
        if snapshot() != original:
            raise RuntimeError('State changed after service recovery')
        checks.append('sigkill_launchd_recovery_state_preserved')
        run(['/usr/sbin/installer', '-pkg', upgrade, '-target', '/'])
        wait_running()
        if snapshot() != original:
            raise RuntimeError('State changed after upgrade')
        verify_installed(upgrade, 'upgrade')
        if operator_hash: checks.append('upgrade_operator_config_preserved')
        run([BINARY, '--system-keychain-lifecycle', 'verify', lifecycle_id, proof])
        checks.append('pkg_upgrade_state_keychain_preserved')
        run(['/usr/sbin/installer', '-pkg', baseline, '-target', '/'])
        wait_running()
        if snapshot() != original:
            raise RuntimeError('State changed after rollback installation')
        # A legacy package ships appsettings.json, so reinstalling it necessarily replaces the operator file.
        legacy_baseline = 'appsettings.json' in expected[baseline]
        verify_installed(baseline, 'rollback', pin_operator_config=not legacy_baseline)
        if operator_hash:
            checks.append('rollback_legacy_package_replaced_config_as_expected' if legacy_baseline else 'rollback_operator_config_preserved')
        run([BINARY, '--system-keychain-lifecycle', 'verify', lifecycle_id, proof])
        checks.append('pkg_rollback_state_keychain_preserved')
        run([BINARY, '--system-keychain-lifecycle', 'delete', lifecycle_id, proof])
        lifecycle = False
        proof.unlink()
        before_uninstall = snapshot()
        run(['/bin/sh', ROOT / 'tools/macos/uninstall.sh'])
        after_uninstall = snapshot()
        result['uninstallEvidence'] = {
            'jobPresent': pid() is not None, 'plistPresent': PLIST.exists(), 'binaryPresent': BINARY.exists(),
            'identityPreserved': after_uninstall[0] == original[0],
            'bufferPreservedSinceSeed': after_uninstall[1] == original[1],
            'bufferPreservedAcrossUninstall': after_uninstall[1] == before_uninstall[1],
            'seedBatchCount': len(original[1]), 'beforeBatchCount': len(before_uninstall[1]),
            'afterBatchCount': len(after_uninstall[1])}
        if pid() or PLIST.exists() or BINARY.exists() or after_uninstall != original:
            raise RuntimeError('Uninstall did not preserve data or remove only own payload')
        checks.append('uninstall_preserves_private_state')
        # The initial preflight proved there was no installation. Delete only this lab's generated state.
        shutil.rmtree(BASE)
        checks.append('owned_lab_state_cleanup')
        installed = False
        result['passed'] = True
    except Exception as error:
        # No command stdout/stderr, hardware identifiers, key material or config values are included.
        result['errorType'] = type(error).__name__
        if isinstance(error, RuntimeError):
            # Only this script's own static messages; subprocess errors may carry command output.
            result['errorMessage'] = str(error)
        result['failedAfter'] = checks[-1] if checks else 'preflight'
    finally:
        if lifecycle and BINARY.exists():
            subprocess.run([str(BINARY), '--system-keychain-lifecycle', 'delete', lifecycle_id, str(proof)], capture_output=True)
        if installed:
            subprocess.run(['/bin/sh', str(ROOT / 'tools/macos/uninstall.sh')], capture_output=True)
        path = args.output / 'result.json'
        path.write_text(json.dumps(result, indent=2) + '\n')
        owner = int(os.environ.get('SUDO_UID', '0'))
        for path in args.output.rglob('*'):
            path.chmod(0o600)
            os.chown(path, owner, -1)
        os.chown(args.output, owner, -1)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['passed'] else 1)


if __name__ == '__main__':
    main()
