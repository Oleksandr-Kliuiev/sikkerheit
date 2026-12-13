"""Inspect an exact macOS desktop PKG without installing or executing its payload."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import plistlib
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('desktop_package', ROOT / 'tools/desktop/package_ui.py')
UI = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(UI)
BUILD_SPEC = importlib.util.spec_from_file_location('build_pkg', ROOT / 'tools/macos/build_pkg.py')
BUILD = importlib.util.module_from_spec(BUILD_SPEC); BUILD_SPEC.loader.exec_module(BUILD)
AGENT = 'no.vardahei.sikkerheit.agent'
DESKTOP = 'no.vardahei.sikkerheit.desktop'
BASE = 'Library/Application Support/Sikkerheit/Agent/bin'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def bom(component):
    rows = subprocess.check_output(['/usr/bin/lsbom', '-p', 'fmug', str(component / 'Bom')], text=True).splitlines()
    for line in rows:
        name, mode, uid, gid = line.split('\t')
        permissions = int(mode, 8)
        require(uid == '0' and gid == '0' and not permissions & 0o022, 'Non-root or writable package entry')
        require(stat.S_ISREG(permissions) or stat.S_ISDIR(permissions), 'Linked or special package entry')
        require(not stat.S_ISDIR(permissions) or permissions & 0o777 == 0o755, 'Directory inaccessible to normal users')
    return len(rows)


def verify_helper(helper, dll, version):
    require(helper.is_file() and not helper.is_symlink(), 'Regular verification helper required')
    require(helper.stat().st_mode & 0o777 == 0o755, 'Wrong verification helper permissions')
    require(helper.read_text() == BUILD.package_verification_helper(version, digest(dll)),
            'Verification helper differs from pinned template')


def inspect(package):
    require(package.is_file() and not package.is_symlink(), 'Regular package required')
    metadata = json.loads(package.with_suffix('.pkg.json').read_text())
    require(digest(package) == metadata['sha256'], 'Package SHA-256 mismatch')
    require(metadata['includesDesktop'] is True and metadata['runtime'] in ('osx-arm64', 'osx-x64'), 'Desktop package required')
    with tempfile.TemporaryDirectory(prefix='sikkerheit-inspect-') as temporary:
        expanded = Path(temporary) / 'expanded'
        subprocess.run(['/usr/sbin/pkgutil', '--expand-full', str(package), str(expanded)], check=True, capture_output=True)
        components = {}
        for file in expanded.glob('*/PackageInfo'):
            info = ET.parse(file).getroot()
            require(info.attrib['identifier'] not in components, 'Duplicate package identifier')
            components[info.attrib['identifier']] = (file.parent, info)
        require(set(components) == {AGENT, DESKTOP}, 'Unexpected package components')
        counts = {}
        for name, (folder, info) in components.items():
            require(info.attrib['version'] == metadata['version'] and info.attrib['auth'] == 'root', 'Wrong component version or privilege')
            counts[name] = bom(folder)
        core, _ = components[AGENT]
        desktop, info = components[DESKTOP]
        require(info.attrib['install-location'] == '/Applications' and info.attrib['relocatable'] == 'false', 'Application may relocate')
        require(not list(info.find('bundle-version')) and not list(info.find('relocate')), 'Downgrade or fixed placement blocked')
        require({e.attrib['id'] for e in info.findall('strict-identifier/bundle')} == {DESKTOP}, 'Bundle identifier guard missing')
        require({p.name for p in (desktop / 'Payload').iterdir()} == {'Sikkerheit.app'}, 'Desktop component contains unrelated files')
        require(not (core / 'Payload/Applications').exists(), 'Core must not package /Applications metadata')
        app = desktop / 'Payload/Sikkerheit.app'
        UI.validate_macos(app, metadata['runtime'], metadata['version'])
        binary = core / 'Payload' / BASE
        verify_helper(binary.parent / 'verify-now.sh', binary / 'Sikkerheit.Agent.dll', metadata['version'])
        require(not (binary / 'appsettings.json').exists(), 'Package must not overwrite operator configuration')
        config = json.loads((binary / 'appsettings.Package.json').read_text())
        require(config == {'Agent': {'ServerUrl': metadata['server'], 'PublicStatusEnabled': True}}, 'Unexpected or private package configuration')
        require((binary / 'candidate-architecture').read_text().strip() == metadata['runtime'], 'Architecture marker mismatch')
        header = (binary / 'Sikkerheit.Agent').read_bytes()[:8]
        require(header[:4] == bytes.fromhex('cffaedfe') and int.from_bytes(header[4:8], 'little') == (0x100000c if metadata['runtime'] == 'osx-arm64' else 0x1000007), 'Wrong native agent architecture')
        startup_file = core / 'Payload/Library/LaunchAgents' / (DESKTOP + '.plist')
        startup = plistlib.loads(startup_file.read_bytes())
        require(startup == {'Label': DESKTOP, 'ProgramArguments': ['/Applications/Sikkerheit.app/Contents/MacOS/Sikkerheit', '--background'],
                           'RunAtLoad': True, 'LimitLoadToSessionType': 'Aqua', 'ProcessType': 'Interactive'}, 'Unexpected user startup')
        refresh = desktop / 'Scripts/postinstall'
        if refresh.exists() or tuple(map(int, metadata['version'].split('.'))) >= (0, 3, 16):
            require(refresh.is_file() and not refresh.is_symlink() and refresh.stat().st_mode & stat.S_IXUSR
                    and refresh.read_bytes() == BUILD.desktop_postinstall(startup_file),
                    'Missing or unexpected desktop refresh script')
            require(info.find("scripts/postinstall[@file='./postinstall']") is not None, 'Desktop refresh not registered')
        for script in ('preinstall', 'postinstall'):
            require('appsettings.json.preserved' in (core / 'Scripts' / script).read_text(), 'Operator configuration is not preserved across upgrade')
        for file in (core / 'Scripts').glob('*'):
            require('@RUNTIME@' not in file.read_text() and '@INCLUDE_UI@' not in file.read_text(), 'Unexpanded installer script')
        payloads = {}
        for name, folder in (('agent', binary), ('desktop', app)):
            payloads[name] = {p.relative_to(folder).as_posix(): digest(p) for p in folder.rglob('*') if p.is_file()}
        return {'passed': True, 'packageSha256': metadata['sha256'], 'version': metadata['version'], 'runtime': metadata['runtime'],
                'installed': False, 'bomEntries': counts, 'payloads': payloads}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = inspect(args.package.resolve())
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2); stream.write('\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'payloads'}))
