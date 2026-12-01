import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('render_atera', Path(__file__).with_name('render_atera.py'))
RMM = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(RMM)


class AteraPins(unittest.TestCase):
    def test_shell_injection_and_missing_pins_refused(self):
        for host, path, sha, version in [('host;id', '/private/tmp/a.pkg', 'a'*64, '0.3.7'),
                                        ('host', '/private/tmp/../a.pkg', 'a'*64, '0.3.7'),
                                        ('host', '/private/tmp/a.pkg', 'missing', '0.3.7'),
                                        ('host', '/private/tmp/a.pkg', 'a'*64, '$(id)')]:
            with self.assertRaises(ValueError):
                RMM.render(host, path, sha, version)

    def test_exact_target_and_package_pins_expanded(self):
        text = RMM.render('lab.local', '/private/tmp/run/a.pkg', 'a'*64, '0.3.7')
        self.assertNotIn('@', text)
        self.assertIn("expected_host='lab.local'", text)
        self.assertIn('no.vardahei.sikkerheit.desktop', text)
        self.assertIn('hw.optional.arm64', text)


if __name__ == '__main__':
    unittest.main()
