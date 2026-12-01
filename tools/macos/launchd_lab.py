"""Explicit owner-operated, disposable installed-agent launchd test. No enrollment, MDM, reboot or OS trust changes."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import uuid

BASE = Path('/Library/Application Support/Sikkerheit/Agent')
DATA = BASE / 'data'
BINARY = BASE / 'bin/Sikkerheit.Agent'
LABEL = 'no.vardahei.sikkerheit.agent'
PLIST = Path('/Library/LaunchDaemons') / (LABEL + '.plist')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, check=True, timeout=120):
    return subprocess.run([str(v) for v in args], check=check, capture_output=True, text=True, timeout=timeout)


def launch_state():
    r = run(['/bin/launchctl', 'print', 'system/' + LABEL], check=False)
    def field(name):
        match = re.search(r'^\s*' + re.escape(name) + r' = ([^\n]+)$', r.stdout, re.M)
        return match[1].strip() if match else None
    return {'present': r.returncode == 0, 'pid': int(field('pid')) if field('pid') else None,
            'runs': int(field('runs') or 0), 'lastExit': field('last exit code')}


def stop():
    if launch_state()['present']: run(['/bin/launchctl', 'bootout', 'system/' + LABEL])
    until = time.monotonic() + 40
    while launch_state()['present']:
        if time.monotonic() > until: raise RuntimeError('Own launchd job did not disappear')
        time.sleep(1)


def wait_running(previous=None):
    until = time.monotonic() + 100
    while time.monotonic() < until:
        p = launch_state()['pid']
        if p and p != previous and (DATA / 'installation.id').is_file():
            time.sleep(2)
            if launch_state()['pid'] == p: return p
        time.sleep(1)
    raise RuntimeError('No stable installed launchd process')


def snapshot():
    with sqlite3.connect(DATA / 'agent.db') as db:
        rows = db.execute('select scan_id,sequence,body from batch order by sequence').fetchall()
        kv = dict(db.execute('select key,value from kv'))
        assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    return {'installationSha256': digest(DATA / 'installation.id'),
            'batches': [{'scanId': i, 'sequence': s, 'bodySha256': hashlib.sha256(body).hexdigest(), 'bytes': len(body)} for i, s, body in rows],
            'serviceStarts': int(kv.get('serviceStarts', 0)), 'running': kv.get('running'), 'lastCrashAt': kv.get('lastCrashAt'),
            'lastAssignedSequence': int(kv.get('lastAssignedSequence', 0))}


def invariant(before, after):
    return before['installationSha256'] == after['installationSha256'] and before['batches'] == after['batches'] and before['lastAssignedSequence'] == after['lastAssignedSequence']


def baseline():
    definitions = {}
    for folder in ['/Library/LaunchDaemons', '/Library/LaunchAgents']:
        for p in Path(folder).glob('*.plist'):
            if p.is_file(): definitions[str(p)] = digest(p)
    boot = run(['/usr/sbin/sysctl', '-n', 'kern.boottime']).stdout
    return {'definitions': definitions, 'bootSeconds': int(re.search(r'\bsec = ([0-9]+)', boot)[1]),
            'proxy': run(['/usr/sbin/scutil', '--proxy']).stdout,
            'receipts': sorted(run(['/usr/sbin/pkgutil', '--pkgs']).stdout.splitlines())}


def new_configuration():
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    return {'configSchemaVersion': 2, 'policyVersion': 1, 'activeCheckIds': ['MAC-%03d' % n for n in range(1, 11)],
            'unsupportedCheckIds': [], 'scanIntervalHours': 24, 'checkInIntervalHours': 4, 'scanJitterMinutes': 0,
            'maxBatchBytes': 262144, 'maxBufferBytes': 104857600, 'maxBufferDays': 7, 'lastAcceptedSequence': 0,
            'lastAcceptedCompletedAt': None, 'minimumAgentVersion': '0.3.3', 'pendingScanRequestId': None, 'serverTime': now}


def check_private_files():
    assert DATA.stat().st_uid == 0 and stat.S_IMODE(DATA.stat().st_mode) == 0o700
    for p in DATA.iterdir():
        assert p.is_file() and not p.is_symlink() and p.stat().st_uid == 0 and stat.S_IMODE(p.stat().st_mode) == 0o600


def copy_verified(work, root):
    manifest = json.loads((work / 'bundle-manifest.json').read_text())
    for name, sha in manifest.items():
        rel = Path(name)
        if rel.is_absolute() or '..' in rel.parts: raise ValueError('Unsafe manifest path')
        src = work / rel
        if src.is_symlink() or any(parent.is_symlink() for parent in src.parents) or digest(src) != sha:
            raise ValueError('Bundle changed or contains symlinks')
        dest = root / rel; dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(src, dest); dest.chmod(0o700 if dest.name in ('Sikkerheit.MacNetworkLab',) else 0o600)
    return manifest


def headless(root, identifier, arguments):
    """Run the installed binary in a fresh *system launchd* job, not the sudo caller's security session."""
    label = 'no.vardahei.sikkerheit.lab.' + identifier + '.' + uuid.uuid4().hex[:8]
    plist = root / (label + '.plist'); stdout = root / (label + '.json'); stderr = root / (label + '.stderr')
    descriptor = {'Label': label, 'ProgramArguments': [str(BINARY), *map(str, arguments)], 'UserName': 'root',
                  'RunAtLoad': True, 'KeepAlive': False, 'Umask': 63, 'ExitTimeOut': 10,
                  'StandardOutPath': str(stdout), 'StandardErrorPath': str(stderr)}
    plist.write_bytes(plistlib.dumps(descriptor)); plist.chmod(0o600)
    def state():
        r = run(['/bin/launchctl', 'print', 'system/' + label], check=False)
        return r, r.stdout
    try:
        run(['/bin/launchctl', 'bootstrap', 'system', plist])
        until = time.monotonic() + 45
        while time.monotonic() < until:
            _, text = state()
            exited = re.search(r'^\s*last exit code = ([0-9]+)$', text, re.M)
            if exited:
                if exited[1] != '0': raise RuntimeError('Installed binary Keychain probe failed in system launchd')
                if not stdout.is_file() or stdout.stat().st_size > 65536: raise RuntimeError('Missing headless JSON proof')
                return json.loads(stdout.read_text())
            time.sleep(1)
        raise RuntimeError('Headless Keychain probe timed out')
    finally:
        if state()[0].returncode == 0: run(['/bin/launchctl', 'bootout', 'system/' + label], check=False)
        until = time.monotonic() + 20
        while state()[0].returncode == 0:
            if time.monotonic() > until: raise RuntimeError('Own auxiliary launchd job did not disappear')
            time.sleep(1)


def main(work):
    if sys.platform != 'darwin' or os.geteuid() != 0: raise ValueError('Local sudo on the selected Mac required')
    work = work.resolve(strict=True); profile = json.loads((work / 'profile.json').read_text())
    ident = profile['identifier']; owner = int(os.environ.get('SUDO_UID', '-1'))
    if not re.fullmatch('[0-9a-f]{32}', ident) or owner < 500 or owner != profile['ownerUid'] or work.stat().st_uid != owner:
        raise ValueError('Owner mismatch')
    if work.name != 'SikkerheitLaunchdLab-' + ident or work.is_symlink(): raise ValueError('Unexpected staging path')
    if digest(work / 'bundle-manifest.json') != profile['manifestSha256']: raise ValueError('Bundle manifest mismatch')
    if BASE.exists() or BASE.is_symlink() or PLIST.exists() or PLIST.is_symlink() or launch_state()['present']:
        raise ValueError('Existing installation; refusing to replace it')
    if run(['/usr/sbin/pkgutil', '--pkg-info', LABEL], check=False).returncode == 0: raise ValueError('Existing package receipt')
    if shutil.disk_usage('/private/tmp').free < 2 * 1024**3: raise ValueError('Need 2 GiB free temporary space')
    before = baseline()
    if time.time() - before['bootSeconds'] < 3600: raise ValueError('Native scan boot delay has not elapsed')
    output = work / 'evidence'; output.mkdir(mode=0o700)
    root = Path('/private/tmp/sikkerheit-launchd-' + ident); root.mkdir(mode=0o700)
    os.umask(0o077)
    checks = []; installed = False; lifecycle = False; immutable = False; clean_error = None
    parent_existed = BASE.parent.exists(); proof = root / 'key-proof.json'; lab_id = str(uuid.uuid4())
    result = {'passed': False, 'checks': checks, 'rootUid': 0, 'enrolled': False, 'externalRequests': False,
              'clockChanged': False, 'installedAgent': True, 'keyNamespace': 'no.vardahei.sikkerheit.lab.' + lab_id.replace('-', '')}
    def record(name, value=True):
        if not value: raise RuntimeError('Check failed: ' + name)
        checks.append({'name': name, 'passed': True})
    try:
        files = copy_verified(work, root)
        spec = importlib.util.spec_from_file_location('system_lab', root / 'system_lab.py')
        common = importlib.util.module_from_spec(spec); spec.loader.exec_module(common)
        packages = [common.verified_package(root / ('Sikkerheit.Agent-' + v + '-osx-arm64-unsigned.pkg')) for v in ['0.3.3', '0.3.4']]
        expected = {p: common.package_payload(p) for p in packages}
        def verify(package, stage):
            record(stage + '_payload_hashes', common.payload_hashes(BASE / 'bin') == expected[package])
            receipt = plistlib.loads(run(['/usr/sbin/pkgutil', '--pkg-info-plist', LABEL]).stdout.encode())
            record(stage + '_receipt', receipt['pkg-version'] == json.loads(package.with_suffix('.pkg.json').read_text())['version'])
            policy = json.loads(run([root / 'probe/Sikkerheit.MacNetworkLab', '--transport-policy-probe', BASE / 'bin']).stdout)
            record(stage + '_production_tls_policy', policy['passed'] and policy['systemTrustUnchanged'])
        BASE.parent.mkdir(mode=0o755, parents=True, exist_ok=True); BASE.mkdir(mode=0o755)
        (BASE / '.launchd-lab-owner').write_text(ident)
        installed = True
        run(['/usr/sbin/installer', '-pkg', packages[0], '-target', '/']); first = wait_running()
        record('pkg_install_launchd_root', run(['/bin/ps', '-o', 'uid=', '-p', first]).stdout.strip() == '0')
        verify(packages[0], 'install'); check_private_files(); record('private_root_0700_0600')
        second = run([BINARY], check=False, timeout=15)
        record('second_service_instance_rejected', second.returncode != 0 and launch_state()['pid'] == first)
        keys = headless(root, ident, ['--system-keychain-self-test', lab_id])
        (output / 'system-keychain.json').write_text(json.dumps(keys, indent=2))
        record('headless_system_keychain_sign_encrypt_nonextractable', keys['passed'] and keys['systemKeychain'])
        lifecycle = True; headless(root, ident, ['--system-keychain-lifecycle', 'create', lab_id, proof])
        headless(root, ident, ['--system-keychain-lifecycle', 'verify', lab_id, proof]); record('persistent_system_keychain_proof')
        stop(); record('clean_stop_running_false', snapshot()['running'] == '0')
        # Seed only a synthetic *local* configuration, never deviceId, credentials or a customer enrollment.
        with sqlite3.connect(DATA / 'agent.db') as db:
            db.execute('insert into kv(key,value) values(?,?) on conflict(key) do update set value=excluded.value',
                       ('configuration', json.dumps(new_configuration())))
        run(['/bin/launchctl', 'bootstrap', 'system', PLIST]); wait_running()
        until = time.monotonic() + 150
        while not snapshot()['batches']:
            if time.monotonic() > until: raise RuntimeError('Installed service did not commit native collection')
            time.sleep(2)
        original = snapshot(); record('native_collection_committed_by_launchd', len(original['batches']) == 1)
        with sqlite3.connect(DATA / 'agent.db') as db: body = db.execute('select body from batch order by sequence limit 1').fetchone()[0]
        batch = json.loads(body); (output / 'launchd-batch.json').write_bytes(body)
        observed = {o['checkId']: o for o in batch['observations']}
        record('all_ten_native_checks_present', set(observed) == set(new_configuration()['activeCheckIds']))
        result['collectionStatuses'] = {k: {'status': o['collectionStatus'], 'reasonCode': o.get('reasonCode')} for k, o in observed.items()}
        # Root sysadminctl can observe a different user: invoke exactly the current console UID for comparison.
        uid = os.stat('/dev/console').st_uid
        if uid < 500: raise RuntimeError('No console owner for the native screen-lock reference')
        lock = run(['/usr/bin/sudo', '-n', '-H', '-u', '#' + str(uid), '--', '/usr/sbin/sysadminctl', '-screenLock', 'status'], check=False)
        match = re.search(r'screenLock (is off|delay is (?:off|immediate|[0-9]+ seconds))$', (lock.stdout or lock.stderr).strip())
        phrase = match[1] if lock.returncode == 0 and match else None
        required = False if phrase in ('is off', 'delay is off') else True if phrase else None
        delay = 0 if phrase == 'delay is immediate' else int(phrase.split()[2]) if phrase and phrase.endswith(' seconds') else None
        facts = observed['MAC-009'].get('evidence') or {}
        (output / 'console-reference.json').write_text(json.dumps({'consoleUid': uid, 'passwordRequired': required, 'passwordDelaySeconds': delay}))
        record('launchd_MAC009_console_reference', observed['MAC-009']['collectionStatus'] == 'collected'
               and facts.get('passwordRequired') == required and facts.get('passwordDelaySeconds') == delay and os.stat('/dev/console').st_uid == uid)
        old = launch_state()['pid']; os.kill(old, signal.SIGKILL); recovered = wait_running(old)
        current = snapshot(); record('sigkill_launchd_recovery', recovered != old and current['serviceStarts'] > original['serviceStarts'] and current['lastCrashAt'] is not None)
        record('sigkill_queue_identity_sequence_preserved', invariant(original, current))
        stop(); clean = snapshot(); record('graceful_stop_state', clean['running'] == '0')
        # Own disposable directory only. BSD immutable flag denies mutation even to a root process.
        os.chflags(DATA, DATA.stat().st_flags | stat.UF_IMMUTABLE); immutable = True
        run(['/bin/launchctl', 'bootstrap', 'system', PLIST])
        until = time.monotonic() + 35; failed = None
        while time.monotonic() < until:
            failed = launch_state()
            if not failed['pid'] and failed['runs'] > 0 and failed['lastExit'] not in (None, '0'): break
            time.sleep(1)
        else: raise RuntimeError('Protected data directory did not reject service startup')
        stop(); os.chflags(DATA, DATA.stat().st_flags & ~stat.UF_IMMUTABLE); immutable = False
        record('actual_filesystem_mutation_denied_state_preserved', invariant(original, snapshot()))
        (output / 'write-denied.json').write_text(json.dumps({'fault': 'BSD UF_IMMUTABLE on own data directory', 'launchd': failed,
            'sqliteFull': False, 'osAclQualification': False}))
        run(['/bin/launchctl', 'bootstrap', 'system', PLIST]); wait_running()
        record('filesystem_protection_removed_recovery', invariant(original, snapshot()))
        for package, stage in [(packages[1], 'upgrade'), (packages[0], 'rollback')]:
            run(['/usr/sbin/installer', '-pkg', package, '-target', '/']); wait_running(); verify(package, stage)
            headless(root, ident, ['--system-keychain-lifecycle', 'verify', lab_id, proof])
            record(stage + '_queue_identity_sequence_keychain_preserved', invariant(original, snapshot()))
        headless(root, ident, ['--system-keychain-lifecycle', 'delete', lab_id, proof]); lifecycle = False
        run(['/bin/sh', root / 'uninstall.sh'])
        record('uninstall_keeps_identity_queue', invariant(original, snapshot()))
        record('own_service_payload_receipt_removed', not launch_state()['present'] and not PLIST.exists() and not BINARY.exists()
               and run(['/usr/sbin/pkgutil', '--pkg-info', LABEL], check=False).returncode != 0)
        (output / 'snapshots.json').write_text(json.dumps({'beforeRecovery': original, 'afterRecovery': current, 'afterUninstall': snapshot()}, indent=2))
        if (BASE / '.launchd-lab-owner').read_text() != ident: raise RuntimeError('Owned installation marker changed')
        shutil.rmtree(BASE); installed = False
        if not parent_existed: BASE.parent.rmdir()
        record('own_state_removed_after_absent_install_preflight')
        result['passed'] = True
    except Exception as error:
        result['errorType'] = type(error).__name__; result['failedAfter'] = checks[-1]['name'] if checks else 'preflight'
        result['assertion'] = str(error)[:240] if isinstance(error, (RuntimeError, ValueError)) else None
        # Only a bounded phase label; command output and credentials never enter the summary.
    finally:
        cleanup_errors = []
        def cleanup_phase(name, action):
            try: action()
            except Exception as error: cleanup_errors.append(name + ':' + type(error).__name__)
        if immutable and DATA.exists():
            cleanup_phase('clear_own_immutable_flag', lambda: os.chflags(DATA, DATA.stat().st_flags & ~stat.UF_IMMUTABLE))
        if lifecycle and BINARY.exists():
            cleanup_phase('remove_own_lab_keychain_items', lambda: run([BINARY, '--system-keychain-lifecycle', 'delete', lab_id, proof]))
        if installed:
            cleanup_phase('stop_own_job', stop)
            if (root / 'uninstall.sh').is_file(): cleanup_phase('uninstall_own_payload', lambda: run(['/bin/sh', root / 'uninstall.sh']))
            if not cleanup_errors and BASE.exists():
                def purge_own_data():
                    if (BASE / '.launchd-lab-owner').read_text() != ident: raise RuntimeError('Ownership marker changed')
                    shutil.rmtree(BASE)
                    if not parent_existed and BASE.parent.exists(): BASE.parent.rmdir()
                cleanup_phase('purge_own_data', purge_own_data)
        clean_error = cleanup_errors or None
        after = baseline(); (output / 'before.json').write_text(json.dumps(before, indent=2)); (output / 'after.json').write_text(json.dumps(after, indent=2))
        result['baselineChanged'] = [key for key in before if before[key] != after[key]]
        result['ownInstallationRemoved'] = not BASE.exists() and not PLIST.exists() and not launch_state()['present']
        result['cleanupError'] = clean_error
        result['passed'] = result['passed'] and not clean_error and not result['baselineChanged'] and result['ownInstallationRemoved']
        shutil.rmtree(root); result['rootDirectoryRemoved'] = not root.exists()
        (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        for path in output.iterdir(): path.chmod(0o600); os.chown(path, owner, -1)
        os.chown(output, owner, -1)
    print(json.dumps(result)); return 0 if result['passed'] else 1


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('--work', type=Path, required=True)
    raise SystemExit(main(p.parse_args().work))
