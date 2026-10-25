#!/usr/bin/env python3
"""Build an unsigned, native macOS lab candidate with Apple's SDK tools. Never installs it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
LABEL = 'no.vardahei.sikkerheit.agent'
BASE = Path('Library/Application Support/Sikkerheit/Agent')


def server_url(value):
    parsed = urlparse(value)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in ('', '/')
            or any(c.isspace() for c in value)):
        raise argparse.ArgumentTypeError('Use a public HTTPS root URL without credentials or parameters')
    return value.rstrip('/') + '/'


def build(args):
    if os.uname().sysname != 'Darwin':
        raise SystemExit('pkgbuild requires macOS')
    dotnet = shutil.which('dotnet') or str(Path.home() / '.dotnet/dotnet')
    destination = args.output.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    output = destination / f'Sikkerheit.Agent-{args.version}-{args.rid}-unsigned.pkg'
    if output.exists():
        raise SystemExit('Refusing to overwrite an existing candidate')
    with tempfile.TemporaryDirectory(prefix='sikkerheit-pkg-') as temporary:
        scratch = Path(temporary)
        payload = scratch / 'root'
        binaries = payload / BASE / 'bin'
        binaries.mkdir(parents=True)
        project = ROOT / 'src/Agent/Sikkerheit.Agent'
        subprocess.run([dotnet, 'restore', str(project), '--locked-mode'], check=True)
        lock_name = f'publish-{args.rid}.packages.lock.json'
        for directory in (project, ROOT / 'src/Agent/Sikkerheit.Agent.Collectors', ROOT / 'src/Sikkerheit.Contracts'):
            (directory / 'obj').mkdir(exist_ok=True)
            shutil.copy2(directory / 'packages.lock.json', directory / 'obj' / lock_name)
        subprocess.run([dotnet, 'publish', str(ROOT / 'src/Agent/Sikkerheit.Agent'), '-c', 'Release',
                        '-r', args.rid, '--self-contained', 'true', '-p:PublishSingleFile=false',
                        '-p:PublishTrimmed=false', '-p:RestoreLockedMode=false', f'-p:NuGetLockFilePath=obj/{lock_name}', f'-p:Version={args.version}', '-o', str(binaries)], check=True)
        (binaries / 'appsettings.json').write_text(json.dumps({'Agent': {'ServerUrl': args.server}}, indent=2) + '\n')
        (binaries / 'candidate-architecture').write_text(args.rid + '\n')
        daemon = payload / 'Library/LaunchDaemons'
        daemon.mkdir(parents=True)
        shutil.copy2(ROOT / 'src/Agent/Installer/MacOS/agent.plist', daemon / f'{LABEL}.plist')
        scripts = scratch / 'scripts'
        scripts.mkdir()
        for name in ('preinstall', 'postinstall'):
            target = scripts / name
            shutil.copy2(ROOT / 'src/Agent/Installer/MacOS' / name, target)
            if name == 'preinstall':
                target.write_text(target.read_text().replace('@RUNTIME@', args.rid))
            target.chmod(0o755)
        # Configuration is public but writable only by the package owner; secrets never enter the package.
        for path in payload.rglob('*'):
            if path.is_file():
                path.chmod(0o755 if path.name == 'Sikkerheit.Agent' or path.suffix == '.dylib' else 0o644)
        subprocess.run(['/usr/bin/plutil', '-lint', str(daemon / f'{LABEL}.plist')], check=True)
        subprocess.run(['/usr/bin/pkgbuild', '--root', str(payload), '--scripts', str(scripts),
                        '--identifier', LABEL, '--version', args.version, '--ownership', 'recommended', str(output)], check=True)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    (output.with_suffix('.pkg.json')).write_text(json.dumps({'file': output.name, 'sha256': digest,
        'runtime': args.rid, 'version': args.version, 'signed': False, 'notarized': False,
        'installed': False, 'server': args.server}, indent=2) + '\n')
    print(json.dumps({'candidate': str(output), 'sha256': digest, 'installed': False}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rid', choices=('osx-arm64', 'osx-x64'), required=True)
    parser.add_argument('--version', default='0.3.3')
    parser.add_argument('--server', type=server_url, required=True)
    parser.add_argument('--output', type=Path, default=ROOT / '.dev/macos-agent/packages')
    args = parser.parse_args()
    import re
    if not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}', args.version):
        parser.error('Version must be three numeric components')
    build(args)


if __name__ == '__main__':
    main()
