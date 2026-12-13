#!/usr/bin/env python3
"""Build an unsigned, native macOS lab candidate with Apple's SDK tools. Never installs it."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
LABEL = 'no.vardahei.sikkerheit.agent'
BASE = Path('Library/Application Support/Sikkerheit/Agent')
SPEC = importlib.util.spec_from_file_location('desktop_package', ROOT / 'tools/desktop/package_ui.py')
DESKTOP = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(DESKTOP)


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
    ui_app = getattr(args, 'ui_app', None)
    if ui_app is not None: DESKTOP.validate_macos(ui_app, args.rid, args.version)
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
        offline = getattr(args, 'offline', False)
        restore_options = []
        if offline:
            config_file = scratch / 'NuGet.Config'
            config_file.write_text('<configuration><packageSources><clear /></packageSources></configuration>')
            restore_options = ['--configfile', str(config_file), '-p:NuGetAudit=false']
        subprocess.run([dotnet, 'restore', str(project), '--locked-mode', *restore_options], check=True)
        lock_name = f'publish-{args.rid}.packages.lock.json'
        for directory in (project, ROOT / 'src/Agent/Sikkerheit.Agent.Collectors', ROOT / 'src/Agent/Sikkerheit.Agent.Status', ROOT / 'src/Sikkerheit.Contracts'):
            (directory / 'obj').mkdir(exist_ok=True)
            shutil.copy2(directory / 'packages.lock.json', directory / 'obj' / lock_name)
        subprocess.run([dotnet, 'publish', str(ROOT / 'src/Agent/Sikkerheit.Agent'), '-c', 'Release',
                        '-r', args.rid, '--self-contained', 'true', '-p:PublishSingleFile=false',
                        '-p:PublishTrimmed=false', '-p:RestoreLockedMode=false', f'-p:NuGetLockFilePath=obj/{lock_name}', f'-p:Version={args.version}',
                        '--disable-build-servers', '-p:UseSharedCompilation=false', '-m:1', *restore_options, '-o', str(binaries)], check=True)
        config = package_configuration(args.server)
        # Never replace an operator's existing appsettings.json during package upgrade.
        (binaries / 'appsettings.json').unlink(missing_ok=True)
        (binaries / 'appsettings.Package.json').write_text(json.dumps({'Agent': config}, indent=2) + '\n')
        (binaries / 'candidate-architecture').write_text(args.rid + '\n')
        helper = payload / BASE / 'verify-now.sh'
        helper.write_text(package_verification_helper(args.version, hashlib.sha256((binaries / 'Sikkerheit.Agent.dll').read_bytes()).hexdigest()))
        daemon = payload / 'Library/LaunchDaemons'
        daemon.mkdir(parents=True)
        shutil.copy2(ROOT / 'src/Agent/Installer/MacOS/agent.plist', daemon / f'{LABEL}.plist')
        if ui_app is not None:
            ui_root = scratch / 'desktop-root'; ui_root.mkdir()
            shutil.copytree(ui_app, ui_root / 'Sikkerheit.app', ignore=shutil.ignore_patterns('*.pdb'))
            startup = payload / 'Library/LaunchAgents'; startup.mkdir(parents=True)
            with (startup / 'no.vardahei.sikkerheit.desktop.plist').open('wb') as stream:
                plistlib.dump({'Label': 'no.vardahei.sikkerheit.desktop', 'ProgramArguments': ['/Applications/Sikkerheit.app/Contents/MacOS/Sikkerheit', '--background'],
                              'RunAtLoad': True, 'LimitLoadToSessionType': 'Aqua', 'ProcessType': 'Interactive'}, stream)
        scripts = scratch / 'scripts'
        scripts.mkdir()
        for name in ('preinstall', 'postinstall'):
            target = scripts / name
            shutil.copy2(ROOT / 'src/Agent/Installer/MacOS' / name, target)
            if name == 'preinstall':
                target.write_text(target.read_text().replace('@RUNTIME@', args.rid).replace('@INCLUDE_UI@', '1' if ui_app is not None else '0'))
            target.chmod(0o755)
        # Configuration is public but writable only by the package owner; secrets never enter the package.
        for root in ([payload, ui_root] if ui_app is not None else [payload]):
            normalize_modes(root)
        subprocess.run(['/usr/bin/plutil', '-lint', str(daemon / f'{LABEL}.plist')], check=True)
        core = scratch / 'agent.pkg' if ui_app is not None else output
        if ui_app is not None:
            DESKTOP.verify_macos_signature(ui_root / 'Sikkerheit.app')
        subprocess.run(['/usr/bin/pkgbuild', '--root', str(payload), '--scripts', str(scripts),
                        '--identifier', LABEL, '--version', args.version, '--ownership', 'recommended', str(core)], check=True)
        if ui_app is not None:
            # An application component avoids packaging /Applications itself or changing its permissions.
            components = scratch / 'components.plist'
            components.write_bytes(plistlib.dumps([{'RootRelativeBundlePath': 'Sikkerheit.app',
                'BundleIsRelocatable': False, 'BundleIsVersionChecked': False,
                'BundleHasStrictIdentifier': True, 'BundleOverwriteAction': 'upgrade'}]))
            desktop = scratch / 'desktop.pkg'
            ui_scripts = scratch / 'desktop-scripts'
            ui_scripts.mkdir()
            refresh = ui_scripts / 'postinstall'
            refresh.write_bytes(desktop_postinstall(startup / 'no.vardahei.sikkerheit.desktop.plist'))
            refresh.chmod(0o755)
            subprocess.run(['/usr/bin/pkgbuild', '--root', str(ui_root), '--install-location', '/Applications',
                            '--scripts', str(ui_scripts),
                            '--component-plist', str(components), '--identifier', 'no.vardahei.sikkerheit.desktop',
                            '--version', args.version, '--ownership', 'recommended', str(desktop)], check=True)
            subprocess.run(['/usr/bin/productbuild', '--package', str(core), '--package', str(desktop), str(output)], check=True)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    (output.with_suffix('.pkg.json')).write_text(json.dumps({'file': output.name, 'sha256': digest,
        'runtime': args.rid, 'version': args.version, 'signed': False, 'notarized': False,
        'installed': False, 'server': args.server, 'includesDesktop': ui_app is not None}, indent=2) + '\n')
    print(json.dumps({'candidate': str(output), 'sha256': digest, 'installed': False}))


def desktop_postinstall(startup):
    template = (ROOT / 'src/Agent/Installer/MacOS/desktop-postinstall').read_bytes()
    return template.replace(b'@PLIST_SHA256@', hashlib.sha256(startup.read_bytes()).hexdigest().encode('ascii'))


def package_configuration(server):
    # The quick-verification helper requires this narrowly scoped public health snapshot.
    return {'ServerUrl': server, 'PublicStatusEnabled': True}


def package_verification_helper(version, dll_sha256):
    """Render the reviewed root-only trigger for any host running this exact package build."""
    import re
    if not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}', version) or not re.fullmatch(r'[0-9a-f]{64}', dll_sha256):
        raise ValueError('Invalid package helper pins')
    template = (ROOT / 'tools/macos/verify_now.sh').read_text()
    host_guard = '''[ "$(/bin/hostname -s)" = '@HOST@' ] || { echo 'wrong_host'; exit 22; }\n'''
    if template.count(host_guard) != 1 or template.count('@VERSION@') != 1 or template.count('@DLL_SHA256@') != 1:
        raise ValueError('Unexpected package helper template')
    rendered = template.replace(host_guard, '').replace('@VERSION@', version).replace('@DLL_SHA256@', dll_sha256)
    if '@HOST@' in rendered: raise ValueError('Unresolved host pin')
    return rendered

def normalize_modes(root):
    # Builds must remain user-readable even when the caller uses the lab's private umask 077.
    root.chmod(0o755)
    for path in root.rglob('*'):
        path.chmod(0o755 if path.is_dir() or path.name in ('Sikkerheit.Agent', 'Sikkerheit.Agent.Desktop', 'Sikkerheit', 'verify-now.sh') or path.suffix == '.dylib' else 0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rid', choices=('osx-arm64', 'osx-x64'), required=True)
    parser.add_argument('--version', default='0.3.3')
    parser.add_argument('--server', type=server_url, required=True)
    parser.add_argument('--output', type=Path, default=ROOT / '.dev/macos-agent/packages')
    parser.add_argument('--ui-app', type=Path, help='Optional reviewed native Sikkerheit.app of the same architecture; no immediate UI launch')
    parser.add_argument('--offline', action='store_true', help='Use only existing NuGet caches, with no package sources')
    args = parser.parse_args()
    import re
    if not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}', args.version):
        parser.error('Version must be three numeric components')
    build(args)


if __name__ == '__main__':
    main()
