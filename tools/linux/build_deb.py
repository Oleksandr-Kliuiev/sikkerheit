"""Assemble a native Debian-family lab package from a frozen self-contained publish; never installs it."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('owned_deb_archive', Path(__file__).with_name('deb_archive.py'))
ARCHIVE = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(ARCHIVE)
UI_SPEC = importlib.util.spec_from_file_location('desktop_package', ROOT / 'tools/desktop/package_ui.py')
DESKTOP = importlib.util.module_from_spec(UI_SPEC); UI_SPEC.loader.exec_module(DESKTOP)


def build(publish, output, version, architecture, origin, desktop=None):
    installer = ROOT / 'src/Agent/Installer/Linux'
    unit_source = (installer / 'sikkerheit-agent.service').read_bytes()
    required = {'PrivateDevices=false', 'DevicePolicy=closed', 'DeviceAllow=block-* r'}
    if not required.issubset(set(unit_source.decode().splitlines())):
        raise ValueError('Stale or unsafe service device profile')
    uri = urlparse(origin)
    if uri.scheme != 'https' or not uri.hostname or uri.username or uri.password or uri.query or uri.fragment or uri.path not in ('', '/'):
        raise ValueError('HTTPS origin without credentials required')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) or architecture not in ('amd64', 'arm64'):
        raise ValueError('Native architecture and three-part version required')
    if publish.is_symlink() or any(p.is_symlink() or not (p.is_dir() or p.is_file()) for p in publish.rglob('*')):
        raise ValueError('Linked or special publish input refused')
    executable = publish / 'Sikkerheit.Agent'
    header = executable.read_bytes()[:20]
    machine = 62 if architecture == 'amd64' else 183
    if executable.is_symlink() or len(header) < 20 or header[:6] != b'\x7fELF\x02\x01' or int.from_bytes(header[18:20], 'little') != machine:
        raise ValueError('Use the native ELF64 Linux publish')
    dependencies = json.loads((publish / 'Sikkerheit.Agent.deps.json').read_text())
    if 'Sikkerheit.Agent/' + version not in dependencies['libraries']:
        raise ValueError('Agent binary version must equal the package version; publish with -p:Version=' + version)
    if desktop is not None: DESKTOP.validate_linux(desktop, architecture)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    package = output / 'package'; control = package / 'DEBIAN'; control.mkdir(parents=True)
    binaries = package / 'opt/sikkerheit/agent'
    shutil.copytree(publish, binaries, ignore=shutil.ignore_patterns('*.pdb'))
    if any(p.is_symlink() for p in package.rglob('*')): raise ValueError('Linked package input refused')
    config = {'ServerUrl': origin.rstrip('/') + '/'}
    if desktop is not None: config['PublicStatusEnabled'] = True
    # Operator settings are migrated by maintainer scripts, never replaced by package defaults.
    (binaries / 'appsettings.json').unlink(missing_ok=True)
    (binaries / 'appsettings.Package.json').write_text(json.dumps({'Agent': config}, indent=2) + '\n')
    (binaries / 'candidate-architecture').write_text(('linux-x64' if architecture == 'amd64' else 'linux-arm64') + '\n')
    for p in binaries.rglob('*'):
        p.chmod(0o755 if p.is_dir() or p.name == 'Sikkerheit.Agent' or p.suffix == '.so' else 0o644)
    unit = package / 'usr/lib/systemd/system'; unit.mkdir(parents=True)
    shutil.copyfile(installer / 'sikkerheit-agent.service', unit / 'sikkerheit-agent.service')
    if desktop is not None:
        DESKTOP.stage_linux(package, desktop)
        path = unit / 'sikkerheit-agent.service'
        path.write_text(path.read_text().replace('StateDirectoryMode=0700', 'StateDirectoryMode=0700\nRuntimeDirectory=sikkerheit-agent-status\nRuntimeDirectoryMode=0755'))
    for name in ('preinst', 'postinst', 'prerm', 'postrm'):
        target = control / name; target.write_text((installer / name).read_text().replace('@ARCH@', architecture).replace('@INCLUDE_UI@', '1' if desktop is not None else '0')); target.chmod(0o755)
    desktop_dependency = ', libgtk-3-0 | libgtk-3-0t64' if desktop is not None else ''
    (control / 'control').write_text(f'''Package: sikkerheit-agent
Version: {version}
Architecture: {architecture}
Maintainer: Sikkerheit Lab <noreply@example.invalid>
Section: admin
Priority: optional
Depends: libc6 (>= 2.35), libgcc-s1, libstdc++6, zlib1g, libssl3 | libssl3t64, libgssapi-krb5-2, ca-certificates, systemd, util-linux{desktop_dependency}
Description: Sikkerheit native Linux read-only security agent
 Self-contained Linux agent with systemd supervision and v2 enrollment.
''')
    # Package ancestors are real shared system directories: never inherit the private staging umask onto /opt or /usr.
    package.chmod(0o755)
    for directory in package.rglob('*'):
        if directory.is_dir(): directory.chmod(0o755)
    payload = {p.relative_to(binaries).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(binaries.rglob('*')) if p.is_file()}
    (control / 'md5sums').write_text(''.join(hashlib.md5(p.read_bytes(), usedforsecurity=False).hexdigest() + '  ' + p.relative_to(package).as_posix() + '\n'
        for p in sorted(package.rglob('*')) if p.is_file() and control not in p.parents))
    deb = output / f'sikkerheit-agent_{version}_{architecture}_unsigned.deb'
    subprocess.run(['dpkg-deb', '--build', '-Zxz', '--root-owner-group', str(package), str(deb)], check=True, capture_output=True)
    shared = ARCHIVE.without_shared_directories(deb)
    proof = {'file': deb.name, 'sha256': hashlib.sha256(deb.read_bytes()).hexdigest(), 'version': version,
             'architecture': architecture, 'origin': origin.rstrip('/') + '/', 'signed': False, 'installed': False,
             'sharedDirectoriesExcluded': shared, 'unitSha256': hashlib.sha256((unit / 'sikkerheit-agent.service').read_bytes()).hexdigest(), 'payload': payload,
             'includesDesktop': desktop is not None}
    deb.with_suffix('.deb.json').write_text(json.dumps(proof, indent=2) + '\n')
    print(json.dumps({k: v for k, v in proof.items() if k != 'payload'}))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--publish', type=Path, required=True); p.add_argument('--output', type=Path, required=True)
    p.add_argument('--version', required=True, help='Explicit package version, matching the published agent')
    p.add_argument('--architecture', choices=['amd64', 'arm64'], required=True)
    p.add_argument('--origin', required=True)
    p.add_argument('--desktop', type=Path, help='Optional reviewed same-architecture GTK3 desktop payload')
    a = p.parse_args()
    build(a.publish.resolve(strict=True), a.output.resolve(), a.version, a.architecture, a.origin, a.desktop.resolve(strict=True) if a.desktop else None)
