"""Compile-only CLR4 host plus pure cross-platform models; no Windows code runs."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit import build_native_launcher as native, package_runtime as package
from password_audit.runtime_manifest import RuntimeInputError, verify_tree

SDK = Path.home() / '.dotnet/sdk/10.0.402'


@unittest.skipUnless((SDK / 'ref/netstandard.dll').is_file() and (SDK / 'Roslyn/bincore/csc.dll').is_file(),
    'Compile-only native host tests require the already cached SDK; never restore or download')
class NativeLauncherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name).resolve()
        cls.build = native.build(SDK, cls.root / 'host')
        cls.executable = Path(cls.build['executable'])

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def candidate(self, name, executable=None, digest=None):
        lock = {'provider': 'Python Software Foundation', 'version': '3.14.10', 'architecture': 'AMD64',
            'archiveSha256': 'a' * 64, 'licenseSha256': hashlib.sha256(b'SYNTHETIC-LICENSE').hexdigest()}
        runtime = {'runtime/' + name: b'SYNTHETIC-NOT-EXECUTABLE' for name in ('python.exe', 'python314.dll',
            'python314.zip', 'python314._pth', 'python3.dll', 'one.pyd', 'two.pyd', 'three.pyd', 'four.dll', 'five.dll', 'six.dll')}
        runtime['runtime/LICENSE.txt'] = b'SYNTHETIC-LICENSE'
        target = self.root / name
        with patch.object(package, 'load_lock', return_value=(lock, 'b' * 64)), patch.object(package, 'runtime_files', return_value=runtime):
            receipt = package.assemble(self.root / 'never-opened.zip', target,
                executable or self.executable, digest or self.build['executableSha256'])
        return target, receipt

    def test_existing_sdk_compiles_clr4_amd64_without_restore_or_extra_framework(self):
        self.assertEqual({'machine': 'AMD64', 'metadataVersion': 'v4.0.30319', 'ilOnly': True}, self.build['pe'])
        self.assertEqual('.NETFramework,Version=v4.8', self.build['targetFramework'])
        for flag in ('downloadsPerformed', 'restorePerformed', 'frameworkInstalled', 'nativeWindowsExecuted',
                     'nativeWindowsQualified', 'productionReleaseApproved', 'newRuntimeDependencyDistributed'):
            self.assertIs(False, self.build[flag])
        references = [arg for arg in self.build['compilerCommand'] if arg.startswith('/r:')]
        self.assertEqual(['/r:' + str(SDK / 'ref/mscorlib.dll'), '/r:' + str(SDK / 'ref/netstandard.dll')], references)
        self.assertIn('/langversion:5', self.build['compilerCommand'])

    def test_optional_native_artifact_is_pinned_and_cannot_make_the_candidate_ready(self):
        target, receipt = self.candidate('native-candidate')
        manifest = verify_tree(target, receipt['manifestSha256'])
        self.assertEqual(self.build['executableSha256'], manifest['files']['Sikkerheit.PasswordAudit.exe']['sha256'])
        self.assertFalse(manifest['readyForRealExports'])
        self.assertIsNone(manifest['releaseReview'])
        self.assertFalse(any(manifest['gates'].values()))
        self.assertNotIn('LogicTests.cs', str(manifest['files']))
        (target / 'Sikkerheit.PasswordAudit.exe.config').write_text('<configuration/>')
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_unexpected_file$'):
            verify_tree(target, receipt['manifestSha256'])

    def test_wrong_native_digest_or_architecture_is_refused_before_candidate_creation(self):
        with self.assertRaisesRegex(RuntimeInputError, '^native_launcher_digest_mismatch$'):
            self.candidate('wrong-digest', digest='0' * 64)
        self.assertFalse((self.root / 'wrong-digest').exists())
        raw = bytearray(self.executable.read_bytes())
        import struct
        pe = struct.unpack_from('<I', raw, 60)[0]
        struct.pack_into('<H', raw, pe + 4, 0xaa64)
        changed = self.root / 'arm64.exe'; changed.write_bytes(raw)
        with self.assertRaisesRegex(RuntimeInputError, '^native_launcher_amd64_required$'):
            self.candidate('wrong-architecture', changed, hashlib.sha256(raw).hexdigest())
        self.assertFalse((self.root / 'wrong-architecture').exists())

    def test_pure_logic_models_exercise_native_source_without_windows_or_child_execution(self):
        target, _ = self.candidate('logic-manifest')
        executable = self.root / 'LogicTests.exe'
        command = [str(SDK.parent.parent / 'dotnet'), str(SDK / 'Roslyn/bincore/csc.dll'), '/nologo', '/noconfig',
            '/nostdlib+', '/langversion:5', '/target:exe', '/platform:anycpu', '/deterministic+', '/optimize+', '/debug-',
            '/warnaserror+', '/main:Sikkerheit.PasswordAudit.Launcher.LogicTests',
            '/r:' + str(SDK / 'ref/mscorlib.dll'), '/r:' + str(SDK / 'ref/netstandard.dll'), '/out:' + str(executable),
            *(str(native.HERE / name) for name in (*native.SOURCES, 'LogicTests.cs'))]
        compiled = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        self.assertEqual(0, compiled.returncode, compiled.stdout + compiled.stderr)
        config = self.root / 'LogicTests.runtimeconfig.json'
        config.write_text(json.dumps({'runtimeOptions': {'tfm': 'net10.0', 'framework':
            {'name': 'Microsoft.NETCore.App', 'version': '10.0.0'}, 'rollForward': 'LatestPatch'}}))
        # .NET10 is the local test harness only. The Windows host remains a CLR4 PE
        # with only the cached Framework-compatible references listed above.
        result = subprocess.run([str(SDK.parent.parent / 'dotnet'), 'exec', '--runtimeconfig', str(config),
            str(executable), str(target / 'manifest.json')], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        model = json.loads(result.stdout)
        self.assertTrue(model['passed'])
        self.assertGreaterEqual(model['assertions'], 70)
        self.assertFalse(model['nativeWindowsExecuted'])


if __name__ == '__main__':
    unittest.main()
