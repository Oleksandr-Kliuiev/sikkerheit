import importlib.util
from pathlib import Path
import plistlib
import unittest
import argparse
import tempfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('build_pkg', ROOT / 'tools/macos/build_pkg.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class MacPackageTests(unittest.TestCase):
    def test_public_payload_does_not_inherit_private_umask(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); nested = root / 'Sikkerheit.app/Contents/MacOS'; nested.mkdir(parents=True, mode=0o700)
            binary = nested / 'Sikkerheit'; binary.write_bytes(b'native')
            config = nested / 'Info.plist'; config.write_bytes(b'public')
            module.normalize_modes(root)
            self.assertEqual(nested.stat().st_mode & 0o777, 0o755)
            self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
            self.assertEqual(config.stat().st_mode & 0o777, 0o644)

    def test_package_helper_is_root_only_and_pinned_to_its_payload(self):
        digest = 'a' * 64
        helper = module.package_verification_helper('0.3.11', digest)
        self.assertIn('root_required', helper)
        self.assertIn(digest, helper)
        self.assertIn('0.3.11', helper)
        self.assertIn('launchctl kill SIGUSR1', helper)
        self.assertNotIn('@HOST@', helper)
        self.assertNotIn('@DLL_SHA256@', helper)
        with self.assertRaises(ValueError): module.package_verification_helper('0.3.11', 'invalid')
        with self.assertRaises(ValueError): module.package_verification_helper('0.3.11;bad', digest)
        with tempfile.TemporaryDirectory() as temp:
            helper_path = Path(temp) / 'verify-now.sh'; helper_path.write_text(helper)
            module.normalize_modes(Path(temp))
            self.assertEqual(helper_path.stat().st_mode & 0o777, 0o755)

    def test_helper_and_status_are_included_in_every_package(self):
        config = module.package_configuration('https://example.invalid/')
        self.assertTrue(config['PublicStatusEnabled'])
        self.assertEqual(config['ServerUrl'], 'https://example.invalid/')

    def test_server_refuses_secrets_and_non_origins(self):
        for value in ('http://host', 'https://user:secret@host', 'https://host/token', 'https://host?q=x', 'https://host/#token', 'https://host/\n'):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                module.server_url(value)
        self.assertEqual(module.server_url('https://agent.lab.invalid'), 'https://agent.lab.invalid/')

    def test_service_is_fixed_root_private_and_throttled(self):
        data = plistlib.loads((ROOT / 'src/Agent/Installer/MacOS/agent.plist').read_bytes())
        self.assertEqual(data['UserName'], 'root')
        self.assertEqual(data['Umask'], 0o077)
        self.assertEqual(data['ThrottleInterval'], 60)
        self.assertEqual(data['ProgramArguments'], ['/Library/Application Support/Sikkerheit/Agent/bin/Sikkerheit.Agent'])
        self.assertNotIn('EnvironmentVariables', data)
        self.assertEqual(data['StandardOutPath'], '/dev/null')


if __name__ == '__main__':
    unittest.main()
