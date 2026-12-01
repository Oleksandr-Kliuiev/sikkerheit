"""Build optional user desktop candidates without installing, signing, launching or registering startup."""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def build(rid, output, version='0.3.3'):
    if output.exists():
        raise ValueError('Fresh output directory required')
    output.mkdir(parents=True)
    dotnet = shutil.which('dotnet') or str(Path.home() / '.dotnet/dotnet')
    mac = rid.startswith('osx-')
    app = output / 'Sikkerheit.app'
    destination = app / 'Contents/Resources/Bridge' if mac else output
    subprocess.run([dotnet, 'publish', str(ROOT / 'src/Agent/Sikkerheit.Agent.Desktop'), '-c', 'Release', '-r', rid,
                    '--self-contained', 'true', '--no-restore', '-p:Version=' + version, '-o', str(destination)], check=True)
    if not mac:
        return output
    if os.uname().sysname != 'Darwin':
        raise ValueError('Native Apple SDK required')
    contents = app / 'Contents'; executable = contents / 'MacOS'; executable.mkdir()
    architecture = 'arm64' if rid == 'osx-arm64' else 'x86_64'
    sources = ROOT / 'src/Agent/Sikkerheit.Agent.MacUI'
    snapshot = output / 'swift-source'; snapshot.mkdir()
    names = ('Card.swift', 'Verification.swift', 'main.swift')
    hashes = {name: hashlib.sha256((sources / name).read_bytes()).hexdigest() for name in names}
    for name in names: shutil.copy2(sources / name, snapshot / name)
    cache = ROOT / '.dev/desktop-swift-cache' / architecture; cache.mkdir(parents=True, exist_ok=True)
    subprocess.run(['/usr/bin/swiftc', '-O', '-target', architecture + '-apple-macosx14.0', '-framework', 'AppKit',
                    '-module-cache-path', str(cache), *[str(snapshot / name) for name in names],
                    '-o', str(executable / 'Sikkerheit')], check=True)
    for name in ('app.icns', 'mark.png', 'mark-dark.png', 'menu-template.png'):
        shutil.copy2(ROOT / 'src/Agent/Branding' / name, contents / 'Resources' / name)
    with (contents / 'Info.plist').open('wb') as stream:
        plistlib.dump({'CFBundleIdentifier': 'no.vardahei.sikkerheit.desktop', 'CFBundleName': 'Sikkerheit',
                      'CFBundleDisplayName': 'Sikkerheit', 'CFBundleExecutable': 'Sikkerheit', 'CFBundleIconFile': 'app.icns',
                      'CFBundlePackageType': 'APPL', 'CFBundleShortVersionString': version, 'CFBundleVersion': version,
                      'LSMinimumSystemVersion': '14.0', 'LSUIElement': True, 'NSHighResolutionCapable': True}, stream)
    if any(hashlib.sha256((sources / name).read_bytes()).hexdigest() != digest for name, digest in hashes.items()):
        raise ValueError('Swift source changed during build; candidate must be rebuilt')
    return app


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rid', choices=('osx-arm64', 'osx-x64', 'linux-x64', 'linux-arm64'), required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--version', default='0.3.3')
    args = parser.parse_args()
    import re
    if not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}', args.version): parser.error('Three-part numeric version required')
    print(build(args.rid, args.output.resolve(), args.version))
