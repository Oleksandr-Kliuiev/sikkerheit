"""Mutation checks keep the active native guards from silently dropping coverage."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('native', ROOT/'tools/rmm/check_native_installer.py')
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class NativeGuards(unittest.TestCase):
    def test_each_safety_boundary_is_guarded(self):
        paths = ['src/Agent/Installer/Native/Product.ps1', 'src/Agent/Installer/Native/Build-Msi.ps1',
                 'src/Agent/Installer/build.ps1', 'src/Agent/Sikkerheit.Agent/Windows/InstallerActions.cs',
                 '.github/workflows/agent-release.yml']
        texts = [(ROOT/path).read_text() for path in paths]
        self.assertEqual([], native.check(*texts))
        for index, before in [(0, 'O:SYG:SYD:P(A;OICI;FA;;;SY)'), (0, 'RemoveExistingProducts=1501'),
                              (0, 'AND NOT UPGRADINGPRODUCTCODE'), (0, '3090'), (0, "MsiHiddenProperties='PROXY'"),
                              (3, 'WindowsIdentity.GetCurrent().IsSystem'), (3, 'SetFailureFlag(service, 4, ref flag)'),
                              (3, 'FileAttributes.ReparsePoint')]:
            with self.subTest(removed=before):
                changed = texts.copy()
                self.assertIn(before, changed[index])
                changed[index] = changed[index].replace(before, 'MUTATED')
                self.assertTrue(native.check(*changed))
        changed = texts.copy()
        changed[4] += '\nWIX_VERSION: 5.0.2'
        self.assertTrue(native.check(*changed))


if __name__ == '__main__':
    unittest.main()
