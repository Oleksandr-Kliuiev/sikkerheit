"""Owner-operated disposable launchd enrollment against the isolated tailnet API. No trust/MDM changes."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import ssl
import sys
import time
import urllib.request


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def default_tags_absent(common):
    queries = [['find-key', '-l', 'no.vardahei.sikkerheit.agent.device'],
               ['find-generic-password', '-s', 'no.vardahei.sikkerheit.agent.enrollment', '-a', 'enrollment-storage']]
    for query in queries:
        reply = common.run(['/usr/bin/security', *query, '/Library/Keychains/System.keychain'], check=False)
        # find-key maps errSecItemNotFound to EXIT_FAILURE; the older password command preserves its low byte (44).
        expected = 1 if query[0] == 'find-key' else 44
        api = 'SecItemCopyMatching' if query[0] == 'find-key' else 'SecKeychainSearchCopyNext'
        missing = 'security: ' + api + ': The specified item could not be found in the keychain.'
        if reply.returncode != expected or reply.stdout.strip() or reply.stderr.strip() != missing:
            raise RuntimeError('Default Keychain item exists or absence cannot be established')
    return True


def main(work):
    if sys.platform != 'darwin' or os.geteuid() != 0: raise ValueError('Local sudo on selected Mac required')
    if work.is_symlink(): raise ValueError('Symlink staging directory')
    work = work.resolve(strict=True); profile = json.loads((work / 'profile.json').read_text())
    ident = profile['identifier']; owner = int(os.environ.get('SUDO_UID', '-1'))
    if not re.fullmatch('[0-9a-f]{32}', ident) or owner < 500 or owner != profile['ownerUid'] or work.stat().st_uid != owner:
        raise ValueError('Owner mismatch')
    if work.name != 'SikkerheitLaunchdLab-' + ident: raise ValueError('Unexpected staging path')
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    if sha(work / 'bundle-manifest.json') != profile['manifestSha256']: raise ValueError('Manifest mismatch')
    manifest = json.loads((work / 'bundle-manifest.json').read_text())
    # Verify the imported helper before it can run as root.
    for name in ['launchd_lab.py', 'system_lab.py']:
        if (work / name).is_symlink() or sha(work / name) != manifest[name]: raise ValueError('Helper mismatch')
    c = load('enrollment_common', work / 'launchd_lab.py')
    if c.BASE.exists() or c.BASE.is_symlink() or c.PLIST.exists() or c.PLIST.is_symlink() or c.launch_state()['present']:
        raise ValueError('Existing installation; refusing to replace it')
    if c.run(['/usr/sbin/pkgutil', '--pkg-info', c.LABEL], check=False).returncode == 0: raise ValueError('Existing receipt')
    default_tags_absent(c)
    if shutil.disk_usage('/private/tmp').free < 2 * 1024**3: raise ValueError('Need 2 GiB temporary space')
    before = c.baseline()
    if time.time() - before['bootSeconds'] < 3600: raise ValueError('Native boot delay has not elapsed')
    secret_path = work / 'secrets.json'
    if secret_path.is_symlink() or sha(secret_path) != profile['secretsSha256']: raise ValueError('Secret file mismatch')
    secret = json.loads(secret_path.read_text())
    if secret['origin'] != 'https://macbook-pro-oleksandr.tail12766b.ts.net:55465/': raise ValueError('Unexpected isolated backend')
    output = work / 'evidence'; output.mkdir(mode=0o700)
    root = Path('/private/tmp/sikkerheit-enrollment-' + ident); root.mkdir(mode=0o700)
    os.umask(0o077)
    checks = []; installed = False; clean_errors = []; parent_existed = c.BASE.parent.exists()
    result = {'passed': False, 'rootUid': 0, 'checks': checks, 'installedAgent': True, 'productionUsed': False,
              'trustChanged': False, 'clockChanged': False, 'enrolled': False}
    def record(name, passed=True):
        if not passed: raise RuntimeError('Check failed: ' + name)
        checks.append({'name': name, 'passed': True})
    def api(path='state', post=False):
        request = urllib.request.Request(secret['origin'] + 'lab/' + path, data=b'{}' if post else None,
                                         headers={'X-Lab-Control': secret['controlToken'], 'Content-Type': 'application/json'})
        # OS trust and DNS name validation remain enabled.
        with urllib.request.urlopen(request, context=ssl.create_default_context(), timeout=20) as reply:
            return json.load(reply)
    def kv():
        with sqlite3.connect(c.DATA / 'agent.db') as db: return dict(db.execute('select key,value from kv'))
    def wait(label, predicate, seconds=150):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            value = predicate()
            if value: return value
            time.sleep(1)
        raise RuntimeError('Timeout: ' + label)
    def restart_due(keys):
        c.stop()
        with sqlite3.connect(c.DATA / 'agent.db') as db:
            for key in keys: db.execute('delete from kv where key=?', (key,))
        c.run(['/bin/launchctl', 'bootstrap', 'system', c.PLIST]); c.wait_running()
    try:
        c.copy_verified(work, root)
        for folder in ['probe']:
            for p in (root / folder).iterdir():
                if p.name.startswith('Sikkerheit.Mac') or p.suffix == '.dylib': p.chmod(0o700)
        (root / 'ownership-proof.json').write_text(json.dumps({'identifier': ident, 'defaultTagsAbsentBeforeInstall': True,
            'enrollmentKeySha256': hashlib.sha256(secret['enrollmentKey'].encode()).hexdigest()}))
        initial = api(); record('ordinary_trusted_https_fresh_isolated_backend', initial['devices'] == 0 and initial['uniqueBatches'] == 0)
        system = load('enrollment_system', root / 'system_lab.py')
        package = system.verified_package(root / 'Sikkerheit.Agent-0.3.3-osx-arm64-unsigned.pkg')
        expected = system.package_payload(package)
        record('package_targets_only_isolated_backend', json.loads(package.with_suffix('.pkg.json').read_text())['server'] == secret['origin'])
        c.BASE.parent.mkdir(mode=0o755, parents=True, exist_ok=True); c.BASE.mkdir(mode=0o755)
        (c.BASE / '.enrollment-lab-owner').write_text(ident); installed = True
        c.run(['/usr/sbin/installer', '-pkg', package, '-target', '/']); pid = c.wait_running()
        record('installed_payload_matches_frozen_package', system.payload_hashes(c.BASE / 'bin') == expected)
        record('installed_launchd_runs_as_root', c.run(['/bin/ps', '-o', 'uid=', '-p', pid]).stdout.strip() == '0')
        # The normal enrollment inbox is the only input; configuration comes from the actual API.
        inbox = c.DATA / 'enrollment.key'; inbox.write_text(secret['enrollmentKey']); inbox.chmod(0o600)
        wait('lost successful scan response retained locally', lambda: kv().get('state') == 'Backoff' and c.snapshot()['batches'] and api()['uniqueBatches'] == 1)
        original = c.snapshot(); saved = kv(); device_id = saved.get('deviceId')
        encrypted = c.DATA / 'enrollment.key.keychain'; encrypted_sha = c.digest(encrypted)
        record('normal_registration_and_protected_enrollment', bool(device_id) and encrypted.stat().st_size > 29 and not inbox.exists())
        result['enrolled'] = True
        configuration = json.loads(saved['configuration'])
        record('actual_v2_configuration_all_ten_mac_checks', configuration['configSchemaVersion'] == 2
               and set(configuration['activeCheckIds']) == {'MAC-%03d' % n for n in range(1, 11)})
        c.check_private_files(); record('root_private_data_permissions')
        with sqlite3.connect(c.DATA / 'agent.db') as db: body = db.execute('select body from batch order by sequence limit 1').fetchone()[0]
        (output / 'first-native-batch.json').write_bytes(body)
        record('native_collected_batch_has_all_ten_checks', {o['checkId'] for o in json.loads(body)['observations']} == set(configuration['activeCheckIds']))
        os.kill(c.launch_state()['pid'], signal.SIGKILL); recovered = c.wait_running(pid)
        record('launchd_recovers_after_lost_receipt', recovered != pid)
        retried = wait('same scan accepted as duplicate', lambda: (s if s['duplicateReceipts'] >= 1 and not c.snapshot()['batches'] else None) if (s := api()) else None)
        current = c.snapshot()
        record('retry_preserves_identity_key_and_sequence', current['installationSha256'] == original['installationSha256']
               and kv().get('deviceId') == device_id and c.digest(encrypted) == encrypted_sha and retried['sessions'] >= 2
               and current['lastAssignedSequence'] == 1 and retried['uniqueBatches'] == 1)
        record('crash_telemetry_persisted', current['serviceStarts'] > original['serviceStarts'] and current['lastCrashAt'] is not None)
        # Bounded lab acceleration: reset only due timestamps in this freshly owned disposable DB, with service stopped.
        restart_due(['lastScanAt', 'lastCheckInAt'])
        delivered = wait('second native scan persisted and assessed', lambda: (s if s['uniqueBatches'] == 2 and s['agentObservations'] == 20
                         and not c.snapshot()['batches'] else None) if (s := api()) else None)
        record('two_batches_twenty_observations_real_postgres', delivered['lastAcceptedSequence'] == 2 and delivered['agentAssessments'] == 20)
        record('capabilities_and_fresh_session_on_backend', delivered['platform'] == 'macos' and delivered['configSchemaVersion'] == 2
               and set(delivered['declaredChecks']) == set(configuration['activeCheckIds']) and delivered['sessions'] >= 2)
        (output / 'delivery.json').write_text(json.dumps({'state': delivered, 'firstBodySha256': hashlib.sha256(body).hexdigest(),
            'encryptedEnrollmentSha256': encrypted_sha, 'keyContinuityVerifiedBySignedSession': True}, indent=2))
        record('admin_revokes_actual_registered_device', api('revoke', True)['revoked'])
        restart_due(['lastCheckInAt'])
        wait('agent obeys device_revoked', lambda: kv().get('state') == 'Revoked')
        revoked = kv()
        record('revocation_clears_identity_configuration_buffer_keys', not revoked.get('deviceId') and not revoked.get('configuration')
               and not c.snapshot()['batches'] and default_tags_absent(c))
        state = api(); time.sleep(20)
        record('revoked_agent_stops_backend_requests', state['requests'] == api()['requests'] and state['status'] == 'revoked')
        (output / 'revocation.json').write_text(json.dumps(state, indent=2))
        api('finish', True); result['passed'] = True
    except Exception as error:
        result['errorType'] = type(error).__name__; result['failedAfter'] = checks[-1]['name'] if checks else 'preflight'
        result['assertion'] = str(error)[:240] if isinstance(error, (RuntimeError, ValueError)) else None
    finally:
        def cleanup(name, action):
            try: action()
            except Exception as error: clean_errors.append(name + ':' + type(error).__name__)
        if installed:
            cleanup('stop_own_agent', c.stop)
            # Preserve proof and files on cleanup failure so owner can recover safely.
            # The installed executable owns its Keychain ACL. A separate probe must never decrypt/delete its secret.
            def cleanup_keys():
                try:
                    if default_tags_absent(c): return
                except RuntimeError: pass
                if (c.BASE / '.enrollment-lab-owner').read_text() != ident: raise RuntimeError('Owner marker changed')
                with sqlite3.connect(c.DATA / 'agent.db') as db:
                    db.execute("insert into kv(key,value) values('state','Revoked') on conflict(key) do update set value=excluded.value")
                c.run(['/bin/launchctl', 'bootstrap', 'system', c.PLIST])
                def absent():
                    try: return default_tags_absent(c)
                    except RuntimeError: return False
                wait('own installed executable removes its keys', absent, seconds=30)
                c.stop()
            cleanup('remove_only_owned_default_keys_via_installed_agent', cleanup_keys)
            if not clean_errors:
                cleanup('uninstall_own_payload', lambda: c.run(['/bin/sh', root / 'uninstall.sh']))
            if not clean_errors:
                def purge():
                    if (c.BASE / '.enrollment-lab-owner').read_text() != ident: raise RuntimeError('Owner marker changed')
                    shutil.rmtree(c.BASE)
                    if not parent_existed: c.BASE.parent.rmdir()
                cleanup('purge_own_data', purge)
        after = c.baseline()
        (output / 'before.json').write_text(json.dumps(before, indent=2)); (output / 'after.json').write_text(json.dumps(after, indent=2))
        result['baselineChanged'] = [k for k in before if before[k] != after[k]]
        result['ownInstallationRemoved'] = not c.BASE.exists() and not c.PLIST.exists() and not c.launch_state()['present']
        result['cleanupError'] = clean_errors or None
        if not clean_errors: shutil.rmtree(root)
        result['rootDirectoryRemoved'] = not root.exists()
        result['passed'] = result['passed'] and not clean_errors and not result['baselineChanged'] and result['ownInstallationRemoved']
        (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        for path in output.iterdir(): path.chmod(0o600); os.chown(path, owner, -1)
        os.chown(output, owner, -1)
    print(json.dumps(result)); return 0 if result['passed'] else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--work', type=Path, required=True)
    raise SystemExit(main(parser.parse_args().work))
