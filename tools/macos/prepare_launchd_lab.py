"""Freeze current sources; build unsigned offline ARM64 PKGs and the existing TLS policy probe. Never installs."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
DOTNET = shutil.which('dotnet') or str(Path.home() / '.dotnet/dotnet')
LABEL = 'no.vardahei.sikkerheit.agent'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(output, server="https://127.0.0.1:9/", enrollment=False):
    origin = urlparse(server)
    if origin.scheme != "https" or not origin.hostname or origin.username or origin.password or origin.query or origin.fragment or origin.path not in ("", "/"):
        raise ValueError("HTTPS origin without credentials required")
    server = server.rstrip("/") + "/"
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = output / 'source'
    folders = ['src/Agent/Sikkerheit.Agent', 'src/Agent/Sikkerheit.Agent.Collectors',
               'src/Agent/Sikkerheit.Agent.Status', 'src/Agent/Branding', 'src/Sikkerheit.Contracts',
               'development-package/specs', 'development-package/examples', 'tools/macos/NetworkLab', 'src/Agent/Installer/MacOS']
    for folder in folders:
        shutil.copytree(ROOT / folder, source / folder, ignore=shutil.ignore_patterns('bin', 'obj', '.DS_Store'))
    support = source / 'tests/Sikkerheit.Agent.Tests/Support'; support.mkdir(parents=True)
    shutil.copyfile(ROOT / 'tests/Sikkerheit.Agent.Tests/Support/FakeServer.cs', support / 'FakeServer.cs')
    for name in ['Directory.Build.props', 'Directory.Packages.props', 'global.json']:
        shutil.copyfile(ROOT / name, source / name)
    (source / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    for name in ['system_lab.py', 'launchd_lab.py', 'enrollment_lab.py', 'vps_enrollment_lab.py', 'vps_collector_reference.py', 'uninstall.sh']:
        shutil.copyfile(ROOT / 'tools/macos' / name, source / 'tools/macos' / name)
    manifest = {p.relative_to(source).as_posix(): digest(p) for p in source.rglob('*') if p.is_file()}
    bundle = output / 'bundle'; bundle.mkdir(mode=0o700)
    def publish(project, destination, version):
        cmd = [DOTNET, 'publish', str(source / project), '-c', 'Release', '-r', 'osx-arm64', '--self-contained', 'true',
               '-p:RuntimeIdentifiers=osx-arm64', '-p:NuGetLockFilePath=obj/launchd.lock.json', '-p:NuGetAudit=false',
               '-p:Version=' + version, '--configfile', str(source / 'NuGet.Config'), '--disable-build-servers',
               '-p:UseSharedCompilation=false', '-m:1', '-o', str(destination), '-v:q', '--nologo']
        with (output / (destination.name + '.log')).open('w') as log:
            subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=300)
    for version in (['0.3.3'] if enrollment else ['0.3.3', '0.3.4']):
        with tempfile.TemporaryDirectory(prefix='sikkerheit-launchd-build-') as temporary:
            root = Path(temporary); payload = root / 'root'; binary = payload / 'Library/Application Support/Sikkerheit/Agent/bin'
            publish('src/Agent/Sikkerheit.Agent/Sikkerheit.Agent.csproj', binary, version)
            (binary / 'appsettings.json').write_text(json.dumps({'Agent': {'ServerUrl': server}}) + '\n')
            (binary / 'candidate-architecture').write_text('osx-arm64\n')
            daemon = payload / 'Library/LaunchDaemons'; daemon.mkdir(parents=True)
            shutil.copyfile(source / 'src/Agent/Installer/MacOS/agent.plist', daemon / (LABEL + '.plist'))
            scripts = root / 'scripts'; scripts.mkdir()
            for name in ['preinstall', 'postinstall']:
                text = (source / 'src/Agent/Installer/MacOS' / name).read_text().replace('@RUNTIME@', 'osx-arm64').replace('@INCLUDE_UI@', '0')
                (scripts / name).write_text(text); (scripts / name).chmod(0o755)
            for path in payload.rglob('*'):
                path.chmod(0o755 if path.is_dir() or path.name == 'Sikkerheit.Agent' or path.suffix == '.dylib' else 0o644)
            package = bundle / ('Sikkerheit.Agent-' + version + '-osx-arm64-unsigned.pkg')
            subprocess.run(['/usr/bin/pkgbuild', '--root', str(payload), '--scripts', str(scripts), '--identifier', LABEL,
                            '--version', version, '--ownership', 'recommended', str(package)], check=True, capture_output=True)
            package.with_suffix('.pkg.json').write_text(json.dumps({'sha256': digest(package), 'runtime': 'osx-arm64',
                'version': version, 'signed': False, 'notarized': False, 'installed': False,
                'server': server, 'syntheticUpgrade': version == '0.3.4'}) + '\n')
    publish('tools/macos/NetworkLab/NetworkLab.csproj', bundle / 'probe', '0.3.3')
    for name in ['system_lab.py', 'launchd_lab.py', 'enrollment_lab.py', 'vps_enrollment_lab.py', 'vps_collector_reference.py', 'uninstall.sh']:
        shutil.copyfile(source / 'tools/macos' / name, bundle / name)
    (bundle / 'source-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    files = {p.relative_to(bundle).as_posix(): digest(p) for p in bundle.rglob('*') if p.is_file()}
    (bundle / 'bundle-manifest.json').write_text(json.dumps(files, indent=2) + '\n')
    archive = output / 'launchd-bundle.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED, compresslevel=5) as z:
        for p in bundle.rglob('*'):
            if p.is_file(): z.write(p, p.relative_to(bundle))
    (output / 'archive.sha256').write_text(digest(archive) + '\n')
    print(json.dumps({'prepared': True, 'archiveSha256': digest(archive), 'installed': False}))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('--output', type=Path, required=True)
    p.add_argument('--server', default='https://127.0.0.1:9/'); p.add_argument('--enrollment', action='store_true')
    args = p.parse_args(); prepare(args.output.resolve(), args.server, args.enrollment)
