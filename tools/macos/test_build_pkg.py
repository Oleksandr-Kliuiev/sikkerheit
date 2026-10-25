import importlib.util
from pathlib import Path
import plistlib
import unittest
import argparse

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('build_pkg', ROOT / 'tools/macos/build_pkg.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class MacPackageTests(unittest.TestCase):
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
