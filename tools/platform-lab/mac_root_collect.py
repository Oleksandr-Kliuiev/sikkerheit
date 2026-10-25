"""One explicitly authorized root collection, with privilege drop, reference reads and owned cleanup. No key stores."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import shutil
import subprocess
import sys


def run(args, env=None):
    p = subprocess.run(args, capture_output=True, timeout=45, env=env)
    return {'exitCode': p.returncode, 'stdout': p.stdout.decode(errors='replace').strip(),
            'stderr': p.stderr.decode(errors='replace').strip()}


def references():
    uid = os.stat('/dev/console').st_uid
    if uid < 500:
        raise ValueError('No interactive console owner')
    user = ['/usr/bin/sudo', '-n', '-H', '-u', '#' + str(uid), '--']
    env = {**os.environ, 'LC_ALL': 'C', 'LANG': 'C'}
    result = {'consoleUid': uid, 'effectiveChildUid': run(user + ['/usr/bin/id', '-u'], env),
              'lock': run(user + ['/usr/sbin/sysadminctl', '-screenLock', 'status'], env),
              'screenSaver': run(user + ['/usr/bin/defaults', '-currentHost', 'read', 'com.apple.screensaver', 'idleTime'], env),
              'power': run(['/usr/bin/pmset', '-g', 'custom'], env)}
    for key, package in [('configuration', 'com.apple.pkg.XProtectPlistConfigData'), ('payload', 'com.apple.pkg.XProtectPayloads')]:
        result[key] = run(['/usr/sbin/pkgutil', '--pkg-info-plist', package], env)
    for key in ['CriticalUpdateInstall', 'ConfigDataInstall']:
        result[key] = run(['/usr/bin/defaults', 'read', '/Library/Preferences/com.apple.SoftwareUpdate', key], env)
    if os.stat('/dev/console').st_uid != uid:
        raise ValueError('Console owner changed during reference reads')
    return result


def compare(native, refs):
    facts = {o['checkId']: o.get('evidence') for o in native['batch']['observations']}
    checks = []
    def check(name, passed):
        checks.append({'name': name, 'passed': bool(passed)})
    check('root_process', native['qualification']['privilege'] == 'root')
    check('only_two_new_checks', set(facts) == {'MAC-009', 'MAC-010'} and all(facts.values()))
    check('no_schema_replacement_or_abandoned', not native['replacements'] and native['abandoned'] == 0)
    target = refs['consoleUid']
    check('reference_effective_uid', refs['effectiveChildUid']['exitCode'] == 0
          and refs['effectiveChildUid']['stdout'] == str(target))
    reads = native['qualification']['consoleReads']
    check('production_console_privilege_drop', len(reads) == 2 and all(r['uid'] == target for r in reads)
          and {r['executable'] for r in reads} == {'/usr/sbin/sysadminctl', '/usr/bin/defaults'})
    lock = refs['lock']; text = lock['stdout'] or lock['stderr']
    # Parse the actual OS phrase independently; "is off" is emitted on macOS 26 even with exit 0.
    status = re.search(r'screenLock (is off|delay is (?:immediate|off|[0-9]+ seconds))$', text)
    required, delay = None, None
    if lock['exitCode'] == 0 and status:
        phrase = status.group(1)
        if phrase == 'delay is immediate': required, delay = True, 0
        elif phrase in ('is off', 'delay is off'): required = False
        elif phrase.startswith('delay is '): required, delay = True, int(phrase.split()[2])
    e = facts.get('MAC-009') or {}
    check('password_requirement_and_delay', e.get('passwordRequired') == required and e.get('passwordDelaySeconds') == delay)
    saver = refs['screenSaver']; expected = int(saver['stdout']) if saver['exitCode'] == 0 and saver['stdout'].isdigit() else None
    check('console_screensaver', e.get('screenSaverIdleSeconds') == expected)
    # Independent profile parser: every advertised power section must contain one non-negative displaysleep value.
    sections = re.split(r'(?m)^\s*(?:Battery|AC|UPS) Power:\s*$', refs['power']['stdout'])[1:]
    values = [re.findall(r'(?m)^\s*displaysleep\s+([0-9]+)\s*$', s) for s in sections]
    complete = refs['power']['exitCode'] == 0 and bool(sections) and all(len(v) == 1 for v in values)
    minutes = [int(v[0]) for v in values] if complete else []
    display = (0 if 0 in minutes else max(minutes) * 60) if complete else None
    check('all_power_profiles', e.get('powerProfilesComplete') == complete and e.get('maxDisplayIdleSeconds') == display)
    e = facts.get('MAC-010') or {}
    for prefix in ['configuration', 'payload']:
        raw = refs[prefix]; receipt = plistlib.loads(raw['stdout'].encode()) if raw['exitCode'] == 0 else {}
        version = receipt.get('pkg-version'); stamp = receipt.get('install-time')
        if version is not None and not re.fullmatch(r'[0-9]+(?:\.[0-9]+)*', str(version)): version = None
        from datetime import datetime, timezone
        at = datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ') if isinstance(stamp, int) else None
        check(prefix + '_receipt', e.get(prefix + 'Version') == version and e.get(prefix + 'InstalledAt') == at)
    settings = [r['stdout'] == '1' if r['exitCode'] == 0 and r['stdout'] in ('0', '1') else None
                for r in [refs['CriticalUpdateInstall'], refs['ConfigDataInstall']]]
    automatic = False if False in settings else True if settings == [True, True] else None
    check('automatic_security_updates', e.get('automaticSecurityUpdatesEnabled') == automatic)
    return {'passed': all(c['passed'] for c in checks), 'total': len(checks), 'checks': checks}


def baseline(home):
    definitions = {}
    for directory in ['/Library/LaunchDaemons', '/Library/LaunchAgents', str(home / 'Library/LaunchAgents')]:
        for p in Path(directory).glob('*.plist'):
            if p.is_file(): definitions[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    boot = run(['/usr/sbin/sysctl', '-n', 'kern.boottime'])
    match = re.search(r'\bsec = ([0-9]+)', boot['stdout'])
    return {'definitions': definitions, 'bootSeconds': int(match[1]) if match else boot,
            'proxy': run(['/usr/sbin/scutil', '--proxy']),
            'receipts': sorted(run(['/usr/sbin/pkgutil', '--pkgs'])['stdout'].splitlines())}


def main(work, storage_faults=False):
    if sys.platform != 'darwin' or os.geteuid() != 0:
        raise ValueError('Explicit sudo/root execution on macOS required')
    work = work.resolve(strict=True)
    p = json.loads((work / 'profile.json').read_text())
    uid = int(os.environ.get('SUDO_UID', '-1'))
    if uid < 500 or p['localOwnerUid'] != uid or work.stat().st_uid != uid:
        raise ValueError('Owner mismatch')
    ident = p['identifier']
    if not re.fullmatch('[0-9a-f]{32}', ident): raise ValueError('Invalid owner ID')
    stage = Path('/private/tmp/sikkerheit-collector-root-' + ident)
    output = work / 'macos-root-evidence'
    if stage.exists() or stage.is_symlink() or output.exists(): raise ValueError('New directories required')
    os.umask(0o077); output.mkdir(mode=0o700); os.chown(output, uid, -1)
    home = Path(pwd.getpwuid(uid).pw_dir)
    stage.mkdir(mode=0o700)
    (stage / 'owner.json').write_text(json.dumps({'identifier': ident}))
    result = {'passed': False, 'rootUid': os.geteuid(), 'keyStoreUsed': False, 'serviceInstalled': False}
    def save(name, value):
        path = output / (name + '.json')
        with path.open('x') as f: json.dump(value, f, indent=2)
        os.chown(path, uid, -1)
    try:
        payload = stage / 'payload'; payload.mkdir(mode=0o700)
        manifest = json.loads((work / 'macos-manifest.json').read_text())['files']
        for name, digest in manifest.items():
            rel = Path(name); src = work / 'payload-osx-arm64' / rel; dst = payload / rel
            if rel.is_absolute() or '..' in rel.parts or src.is_symlink() or not src.resolve().is_relative_to(work):
                raise ValueError('Unsafe payload')
            dst.parent.mkdir(parents=True, exist_ok=True)
            with src.open('rb') as source, dst.open('xb') as target: shutil.copyfileobj(source, target)
            if hashlib.sha256(dst.read_bytes()).hexdigest() != digest: raise ValueError('Payload mismatch')
            if name in ('Sikkerheit.NativeProbe', 'Sikkerheit.FaultProbe'): dst.chmod(0o700)
        save('payload-verified', {'files': len(manifest), 'collectorSha256': manifest['Sikkerheit.Agent.Collectors.dll']})
        before = baseline(home); save('before', before)
        reference = references(); save('reference-before', reference)
        (stage / 'home').mkdir(mode=0o700)
        env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(stage / 'home'), 'LC_ALL': 'C', 'LANG': 'C',
               'DOTNET_ROOT': str(home / '.dotnet'), 'DOTNET_EnableDiagnostics': '0', 'DOTNET_CLI_TELEMETRY_OPTOUT': '1'}
        execution = run([str(payload / 'Sikkerheit.NativeProbe'), 'collect-new', str(stage / 'run')], env)
        save('execution', execution)
        if execution['exitCode'] != 0: raise ValueError('Native probe failed')
        native = json.loads((stage / 'run/native.json').read_text()); save('native', native)
        after_ref = references(); save('reference-after', after_ref)
        comparison = compare(native, reference); save('comparison-before', comparison)
        comparison_after = compare(native, after_ref); save('comparison-after', comparison_after)
        if storage_faults:
            if 'Sikkerheit.FaultProbe' not in manifest: raise ValueError('Frozen fault probe required')
            execution_faults = run([str(payload / 'Sikkerheit.FaultProbe'), 'run', str(stage / 'storage-faults')], env)
            save('storage-execution', execution_faults)
            if execution_faults['exitCode'] != 0: raise ValueError('Storage fault probe failed')
            faults = json.loads((stage / 'storage-faults/result.json').read_text()); save('storage-faults', faults)
            result['storageFaultsPassed'] = faults['status'] == 'passed' and faults['total'] == 10
            if not result['storageFaultsPassed']: raise ValueError('Incomplete storage fault evidence')
        after = baseline(home); save('after', after)
        result['baselineChanged'] = [key for key in before if before[key] != after[key]]
        result['passed'] = comparison['passed'] and comparison_after['passed'] and not result['baselineChanged']
    except Exception as error:
        result['errorType'] = type(error).__name__
        raise
    finally:
        if not stage.is_symlink() and (stage / 'owner.json').is_file() and json.loads((stage / 'owner.json').read_text())['identifier'] == ident:
            shutil.rmtree(stage)
        result['ownedDirectoryRemoved'] = not stage.exists()
        save('result', result)
    print(json.dumps(result))
    return 0 if result['passed'] and result['ownedDirectoryRemoved'] else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--storage-faults', action='store_true', help='Also run frozen isolated AgentDatabase fault probe; no service or key stores')
    args = parser.parse_args()
    try: raise SystemExit(main(args.work, args.storage_faults))
    except Exception as error:
        print(json.dumps({'passed': False, 'errorType': type(error).__name__})); raise SystemExit(1)
