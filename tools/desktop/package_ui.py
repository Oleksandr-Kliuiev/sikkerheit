"""Validate and stage an explicitly selected native desktop candidate. No execution or installation."""
from pathlib import Path
import plistlib
import shutil
import subprocess


def regular_tree(path):
    if path.is_symlink() or not path.is_dir(): raise ValueError('Regular desktop directory required')
    if any(p.is_symlink() or not (p.is_dir() or p.is_file()) for p in path.rglob('*')):
        raise ValueError('Linked or special desktop payload refused')


def validate_macos(app, rid, version=None):
    regular_tree(app)
    info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    if info.get('CFBundleIdentifier') != 'no.vardahei.sikkerheit.desktop' or info.get('CFBundleExecutable') != 'Sikkerheit' or info.get('LSUIElement') is not True:
        raise ValueError('Unexpected macOS desktop bundle')
    if version is not None and (info.get('CFBundleVersion') != version or info.get('CFBundleShortVersionString') != version):
        raise ValueError('Desktop bundle version must match the package version')
    cpu = 0x100000c if rid == 'osx-arm64' else 0x1000007
    for name in ('MacOS/Sikkerheit', 'Resources/Bridge/Sikkerheit.Agent.Desktop'):
        header = (app / 'Contents' / name).read_bytes()[:8]
        if header[:4] != bytes.fromhex('cffaedfe') or int.from_bytes(header[4:8], 'little') != cpu:
            raise ValueError('Wrong desktop Mach-O architecture')
    if not (app / 'Contents/Resources/app.icns').is_file(): raise ValueError('Company icon required')
    verify_macos_signature(app)


def verify_macos_signature(app):
    # The Swift linker alone does not cover Info.plist or the resources in the app bundle.
    if not (app / 'Contents/_CodeSignature/CodeResources').is_file():
        raise ValueError('Missing macOS application resource signature')
    result = subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)], check=False)
    if result.returncode:
        raise ValueError('Invalid macOS application signature')


def validate_linux(payload, architecture):
    regular_tree(payload)
    header = (payload / 'Sikkerheit.Agent.Desktop').read_bytes()[:20]
    if header[:6] != b'\x7fELF\x02\x01' or len(header) != 20 or int.from_bytes(header[18:20], 'little') != (62 if architecture == 'amd64' else 183):
        raise ValueError('Wrong desktop ELF architecture')
    if len((payload / 'Branding/tray.argb').read_bytes()) != 4096: raise ValueError('Company tray icon required')


def stage_linux(package, payload):
    destination = package / 'opt/sikkerheit/desktop'
    shutil.copytree(payload, destination, ignore=shutil.ignore_patterns('*.pdb'))
    for path in destination.rglob('*'):
        path.chmod(0o755 if path.is_dir() or path.name == 'Sikkerheit.Agent.Desktop' or path.suffix == '.so' else 0o644)
    applications = package / 'usr/share/applications'; applications.mkdir(parents=True, exist_ok=True)
    entry = '[Desktop Entry]\nType=Application\nName=Sikkerheit\nComment=Status for sikkerhetsagenten\nExec=/opt/sikkerheit/desktop/Sikkerheit.Agent.Desktop\nIcon=no.vardahei.sikkerheit\nTerminal=false\nCategories=System;Security;\nStartupNotify=true\n'
    (applications / 'no.vardahei.sikkerheit.desktop').write_text(entry)
    icons = package / 'usr/share/icons/hicolor'; icons.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(payload / 'Branding/hicolor', icons, dirs_exist_ok=True)
    startup = package / 'etc/xdg/autostart'; startup.mkdir(parents=True, exist_ok=True)
    (startup / 'no.vardahei.sikkerheit.desktop').write_text(entry.replace('Exec=/opt/sikkerheit/desktop/Sikkerheit.Agent.Desktop\n', 'Exec=/opt/sikkerheit/desktop/Sikkerheit.Agent.Desktop --background\n').replace('StartupNotify=true', 'StartupNotify=false'))
