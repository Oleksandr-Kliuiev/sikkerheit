import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('inspect_pkg', ROOT / 'tools/macos/inspect_pkg.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class VerificationHelperInspectionTests(unittest.TestCase):
    def test_helper_rejects_changed_payload_template_and_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dll = root / 'Sikkerheit.Agent.dll'; dll.write_bytes(b'synthetic candidate')
            helper = root / 'verify-now.sh'
            helper.write_text(module.BUILD.package_verification_helper('0.3.11', module.digest(dll)))
            helper.chmod(0o755)
            module.verify_helper(helper, dll, '0.3.11')
            dll.write_bytes(b'different candidate')
            with self.assertRaises(ValueError): module.verify_helper(helper, dll, '0.3.11')
            dll.write_bytes(b'synthetic candidate')
            helper.write_text(helper.read_text() + '\necho unexpected\n')
            with self.assertRaises(ValueError): module.verify_helper(helper, dll, '0.3.11')
            helper.write_text(module.BUILD.package_verification_helper('0.3.11', module.digest(dll)))
            helper.chmod(0o777)
            with self.assertRaises(ValueError): module.verify_helper(helper, dll, '0.3.11')

    def test_helper_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dll = root / 'agent'; dll.write_bytes(b'agent')
            target = root / 'target'; target.write_text('synthetic')
            link = root / 'verify-now.sh'; link.symlink_to(target)
            with self.assertRaises(ValueError): module.verify_helper(link, dll, '0.3.11')


if __name__ == '__main__':
    unittest.main()
