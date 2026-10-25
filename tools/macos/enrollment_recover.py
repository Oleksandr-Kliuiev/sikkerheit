"""One-time recovery of this lab's failed external Keychain probe, then a fresh enrollment qualification."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import time


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def main(old, new):
    if os.geteuid() != 0: raise ValueError('Local root required')
    old = old.resolve(strict=True); new = new.resolve(strict=True)
    profile = json.loads((old / 'profile.json').read_text()); current = json.loads((new / 'profile.json').read_text())
    ident = profile['identifier']; owner = int(os.environ.get('SUDO_UID', '-1'))
    if owner < 500 or owner != profile['ownerUid'] or owner != current['ownerUid']: raise ValueError('Owner mismatch')
    if old.name != 'SikkerheitLaunchdLab-' + ident or new.name != 'SikkerheitLaunchdLab-' + current['identifier']:
        raise ValueError('Wrong stage')
    root = Path('/private/tmp/sikkerheit-enrollment-' + ident)
    if root.is_symlink() or root.stat().st_uid != 0: raise ValueError('Root proof ownership mismatch')
    proof = json.loads((root / 'ownership-proof.json').read_text())
    if proof['identifier'] != ident or not proof['defaultTagsAbsentBeforeInstall']: raise ValueError('Missing initial absence proof')
    manifest = json.loads((old / 'bundle-manifest.json').read_text())
    if hashlib.sha256((old / 'bundle-manifest.json').read_bytes()).hexdigest() != profile['manifestSha256']:
        raise ValueError('Old manifest mismatch')
    for name in ['launchd_lab.py', 'system_lab.py']:
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != manifest[name]: raise ValueError('Root helper changed')
    c = load('recovery_common', root / 'launchd_lab.py')
    if (c.BASE / '.enrollment-lab-owner').read_text() != ident or c.launch_state()['present']:
        raise ValueError('Not the stopped own installation')
    system = load('recovery_system', root / 'system_lab.py')
    package = system.verified_package(root / 'Sikkerheit.Agent-0.3.3-osx-arm64-unsigned.pkg')
    if system.payload_hashes(c.BASE / 'bin') != system.package_payload(package): raise ValueError('Installed payload changed')
    fresh_manifest = json.loads((new / 'bundle-manifest.json').read_text())
    if hashlib.sha256((new / 'bundle-manifest.json').read_bytes()).hexdigest() != current['manifestSha256']:
        raise ValueError('Fresh manifest mismatch')
    if hashlib.sha256((new / 'enrollment_lab.py').read_bytes()).hexdigest() != fresh_manifest['enrollment_lab.py']:
        raise ValueError('Fresh helper mismatch')
    fresh = load('recovery_enrollment', new / 'enrollment_lab.py')
    # Recovery only: mark this stopped, disposable installation Revoked. This is not network revocation evidence.
    # It lets the original executable (the Keychain ACL owner) delete its own remaining AES item.
    with sqlite3.connect(c.DATA / 'agent.db') as db:
        db.execute("insert into kv(key,value) values('state','Revoked') on conflict(key) do update set value=excluded.value")
    c.run(['/bin/launchctl', 'bootstrap', 'system', c.PLIST])
    try:
        until = time.monotonic() + 45
        while True:
            try:
                if fresh.default_tags_absent(c): break
            except RuntimeError: pass
            if time.monotonic() > until: raise RuntimeError('Installed agent did not remove its own key; proof preserved')
            time.sleep(1)
    finally: c.stop()
    c.run(['/bin/sh', root / 'uninstall.sh'])
    if (c.BASE / '.enrollment-lab-owner').read_text() != ident: raise ValueError('Own marker changed')
    shutil.rmtree(c.BASE)
    if c.BASE.parent.exists() and not any(c.BASE.parent.iterdir()): c.BASE.parent.rmdir()
    before = json.loads((old / 'evidence/before.json').read_text()); after = c.baseline()
    changed = [key for key in before if before[key] != after[key]]
    if changed: raise RuntimeError('Recovery baseline mismatch; proof preserved')
    shutil.rmtree(root)
    result_path = old / 'evidence/result.json'; result = json.loads(result_path.read_text())
    (old / 'evidence/failed-run.json').write_text(json.dumps(result, indent=2))
    result.update({'ownInstallationRemoved': True, 'rootDirectoryRemoved': True, 'cleanupError': None,
                   'baselineChanged': [], 'cleanupRecoveredByOriginalExecutable': True})
    result_path.write_text(json.dumps(result, indent=2))
    for path in (old / 'evidence').iterdir(): path.chmod(0o600); os.chown(path, owner, -1)
    os.chown(old / 'evidence', owner, -1)
    archive = old / 'return.zip'
    if archive.exists(): archive.unlink()  # Force a new evidence archive including recovery and the original failure.
    print(json.dumps({'previousLabCleanupRecovered': True, 'defaultTagsAbsent': True, 'baselineChanged': []}))
    return fresh.main(new)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--old', type=Path, required=True); parser.add_argument('--new', type=Path, required=True)
    args = parser.parse_args(); raise SystemExit(main(args.old, args.new))
