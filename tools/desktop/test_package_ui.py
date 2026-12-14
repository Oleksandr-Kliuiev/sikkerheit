import importlib.util
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('ui_package', Path(__file__).with_name('package_ui.py'))
UI = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(UI)


class DesktopPackageRefusals(unittest.TestCase):
    def test_linked_payload_is_not_copied(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); payload = root / 'payload'; payload.mkdir(); (payload / 'foreign').symlink_to('/etc/passwd')
            with self.assertRaises(ValueError): UI.regular_tree(payload)

    def test_desktop_must_match_linux_package_architecture(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); raw = bytearray(20); raw[:6] = b'\x7fELF\x02\x01'; raw[18:20] = (62).to_bytes(2, 'little')
            (root / 'Sikkerheit.Agent.Desktop').write_bytes(raw)
            with self.assertRaises(ValueError): UI.validate_linux(root, 'arm64')

    def test_foreign_macos_bundle_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            app = Path(temp) / 'Sikkerheit.app'; (app / 'Contents').mkdir(parents=True)
            (app / 'Contents/Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier': 'other.application'}))
            with self.assertRaises(ValueError): UI.validate_macos(app, 'osx-arm64')

    def test_linked_macos_executable_is_refused_before_inspection(self):
        with tempfile.TemporaryDirectory() as temp:
            app = Path(temp); (app / 'Contents').mkdir(); (app / 'Contents/binary').symlink_to('/bin/sh')
            with self.assertRaises(ValueError): UI.validate_macos(app, 'osx-arm64')

    def test_macos_ui_version_must_match_service_package(self):
        with tempfile.TemporaryDirectory() as temp:
            app = Path(temp); (app / 'Contents').mkdir()
            (app / 'Contents/Info.plist').write_bytes(plistlib.dumps({
                'CFBundleIdentifier': 'no.vardahei.sikkerheit.desktop', 'CFBundleExecutable': 'Sikkerheit',
                'LSUIElement': True, 'CFBundleVersion': '0.3.6', 'CFBundleShortVersionString': '0.3.6'}))
            with self.assertRaisesRegex(ValueError, 'version'):
                UI.validate_macos(app, 'osx-arm64', '0.3.7')

    def test_macos_executable_without_signed_resources_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(UI.subprocess, 'run') as run:
            app = Path(temp) / 'Sikkerheit.app'
            with self.assertRaisesRegex(ValueError, 'resource signature'):
                UI.verify_macos_signature(app)
            run.assert_not_called()

    def test_macos_signature_failure_blocks_packaging(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(UI.subprocess, 'run') as run:
            app = Path(temp) / 'Sikkerheit.app'
            resources = app / 'Contents/_CodeSignature/CodeResources'
            resources.parent.mkdir(parents=True)
            resources.write_bytes(b'invalid')
            run.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, 'Invalid macOS application signature'):
                UI.verify_macos_signature(app)
            run.assert_called_once_with(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)], check=False)
            run.return_value.returncode = 0
            UI.verify_macos_signature(app)


if __name__ == '__main__': unittest.main()
