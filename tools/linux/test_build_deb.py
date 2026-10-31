"""Package refusal checks run without dpkg, elevation, or a fake successful installation."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('linux_deb',Path(__file__).with_name('build_deb.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class PackageRefusals(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name);self.publish=self.root/'publish';self.publish.mkdir()
        h=bytearray(20);h[:6]=b'\x7fELF\x02\x01';h[18:20]=(62).to_bytes(2,'little');(self.publish/'Sikkerheit.Agent').write_bytes(h)
        (self.publish/'Sikkerheit.Agent.deps.json').write_text(json.dumps({'libraries':{'Sikkerheit.Agent/0.3.3':{}}}))
    def tearDown(self):self.temp.cleanup()
    def refused(self,architecture='amd64',version='0.3.3',origin='https://example.invalid/'):
        with self.assertRaises(ValueError):module.build(self.publish,self.root/'output',version,architecture,origin)
        self.assertFalse((self.root/'output').exists())
    def test_wrong_native_architecture(self):self.refused(architecture='arm64')
    def test_package_cannot_hide_a_different_binary_version(self):self.refused(version='0.3.4')
    def test_cli_requires_explicit_version_before_packaging(self):
        result=subprocess.run([sys.executable,'-I',str(Path(__file__).with_name('build_deb.py')),
            '--publish',str(self.publish),'--output',str(self.root/'output'),
            '--architecture','amd64','--origin','https://example.invalid/'],capture_output=True,text=True)
        self.assertEqual(2,result.returncode)
        self.assertIn('--version',result.stderr)
        self.assertFalse((self.root/'output').exists())
    def test_credentials_cannot_be_embedded_in_origin(self):self.refused(origin='https://name:secret@example.invalid/')
    def test_windows_or_truncated_payload_refused(self):
        (self.publish/'Sikkerheit.Agent').write_bytes(b'MZ');self.refused()
    def test_linked_executable_refused(self):
        executable=self.publish/'Sikkerheit.Agent';other=self.root/'elf';executable.rename(other);executable.symlink_to(other);self.refused()
    def test_linked_dependency_cannot_be_dereferenced_into_a_package(self):
        foreign=self.root/'private';foreign.write_text('Never copy this')
        (self.publish/'dependency.so').symlink_to(foreign);self.refused()
    def test_stale_service_profile_is_refused_before_packaging(self):
        original=module.ROOT
        try:
            module.ROOT=self.root
            installer=self.root/'src/Agent/Installer/Linux';installer.mkdir(parents=True)
            (installer/'sikkerheit-agent.service').write_text('[Service]\nPrivateDevices=true\n')
            self.refused()
        finally:module.ROOT=original


if __name__=='__main__':unittest.main()
