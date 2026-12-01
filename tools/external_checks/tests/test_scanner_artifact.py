"""Offline artifact integrity and native import guards, without Docker or network access."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import scanner_artifact as artifact


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / 'artifact'
        self.directory.mkdir()
        for name in artifact.expected_files('amd64'):
            target = self.directory / name
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(b'synthetic offline artifact')
        self.catalog = {'managedExecutionApproved': False, 'version': '6.0.4', 'platforms': {'linux/amd64': {
            'imageId': 'sha256:' + 'a' * 64, 'buildInputsSha256': artifact.sha(self.directory / 'build-inputs.json'),
            'licensesSha256': artifact.sha(self.directory / 'locks/licenses-amd64.json'),
            'requirementsSha256': artifact.sha(self.directory / 'locks/requirements-amd64.lock')}}}
        (self.directory / 'candidates.json').write_text(json.dumps(self.catalog))
        self.manifest = {'schemaVersion': artifact.SCHEMA, 'tool': 'checkdmarc', 'version': '6.0.4',
                         'platform': 'linux/amd64', 'imageId': 'sha256:' + 'a' * 64,
                         'managedExecutionApproved': False,
                         'files': {name: artifact.sha(self.directory / name) for name in artifact.expected_files('amd64')}}
        self.digest = self.sign()

    def sign(self):
        path = self.directory / 'artifact.json'
        path.write_text(json.dumps(self.manifest))
        return artifact.sha(path)

    def test_valid_bundle_has_no_execution_approval(self):
        result = artifact.verify(self.directory, self.digest)
        self.assertEqual(10, result['verifiedFiles'])
        self.assertIs(False, result['managedExecutionApproved'])

    def test_wrong_out_of_band_digest(self):
        with self.assertRaisesRegex(ValueError, 'manifest_digest_mismatch'):
            artifact.verify(self.directory, 'b' * 64)

    def test_missing_modified_or_extra_file(self):
        target = self.directory / 'scanner-image.tar'
        original = target.read_bytes()
        for action in ('missing', 'modified', 'extra'):
            with self.subTest(action=action):
                target.write_bytes(original)
                extra = self.directory / 'extra.json'
                if action == 'missing':
                    target.unlink()
                elif action == 'modified':
                    target.write_bytes(b'changed')
                else:
                    extra.write_text('{}')
                with self.assertRaises(ValueError):
                    artifact.verify(self.directory, self.digest)
                extra.unlink(missing_ok=True)

    def test_symlink_file_or_directory_rejected(self):
        for relative in ('normalizer_service.py', 'locks'):
            with self.subTest(relative=relative):
                target = self.directory / relative
                moved = self.directory.parent / (target.name + '-original')
                target.rename(moved)
                target.symlink_to(moved, target_is_directory=moved.is_dir())
                with self.assertRaisesRegex(ValueError, 'regular_artifact_files_required'):
                    artifact.verify(self.directory, self.digest)
                target.unlink()
                moved.rename(target)
        alias = self.directory.with_name('alias')
        alias.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'artifact_directory'):
            artifact.verify(alias, self.digest)

    def test_closed_manifest_and_no_automatic_approval(self):
        for name, value in (('managedExecutionApproved', True), ('platform', 'linux/riscv64'),
                            ('schemaVersion', 'future'), ('extra', 'value')):
            with self.subTest(name=name):
                original = dict(self.manifest)
                self.manifest[name] = value
                with self.assertRaisesRegex(ValueError, 'invalid_artifact_manifest'):
                    artifact.verify(self.directory, self.sign())
                self.manifest = original

    def test_file_traversal_even_with_new_trusted_manifest(self):
        self.manifest['files']['../outside'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'invalid_artifact_files'):
            artifact.verify(self.directory, self.sign())

    def test_replaced_image_or_build_inputs_binding(self):
        for field in ('imageId', 'version'):
            with self.subTest(field=field):
                original = self.manifest[field]
                self.manifest[field] = 'sha256:' + 'b' * 64 if field == 'imageId' else 'other'
                with self.assertRaisesRegex(ValueError, 'candidate_binding_mismatch'):
                    artifact.verify(self.directory, self.sign())
                self.manifest[field] = original
        self.catalog['platforms']['linux/amd64']['buildInputsSha256'] = 'b' * 64
        path = self.directory / 'candidates.json'
        path.write_text(json.dumps(self.catalog))
        self.manifest['files']['candidates.json'] = artifact.sha(path)
        with self.assertRaisesRegex(ValueError, 'candidate_binding_mismatch'):
            artifact.verify(self.directory, self.sign())

    def test_duplicate_manifest_key(self):
        path = self.directory / 'artifact.json'
        path.write_text(path.read_text()[:-1] + ',"tool":"checkdmarc"}')
        with self.assertRaisesRegex(ValueError, 'duplicate_field'):
            artifact.verify(self.directory, artifact.sha(path))

    def test_load_cannot_touch_docker_before_integrity_and_rootless_guards(self):
        with patch.object(artifact, 'docker') as docker, patch('normalizer_service.require_rootless',
                                                              side_effect=ValueError('rootless_required')):
            with self.assertRaisesRegex(ValueError, 'manifest_digest_mismatch'):
                artifact.load(self.directory, 'b' * 64)
            with self.assertRaisesRegex(ValueError, 'rootless_required'):
                artifact.load(self.directory, self.digest)
            docker.assert_not_called()

    def test_load_rejects_emulated_platform_and_missing_cgroups_before_import(self):
        for architecture, driver in (('aarch64', 'systemd'), ('x86_64', 'none')):
            with self.subTest(architecture=architecture, driver=driver):
                daemon = json.dumps({'Architecture': architecture, 'CgroupVersion': '2', 'CgroupDriver': driver}).encode()
                with patch.object(artifact, 'docker', return_value=daemon) as docker, \
                        patch('normalizer_service.require_rootless'):
                    with self.assertRaisesRegex(ValueError, 'native_platform_and_cgroups_required'):
                        artifact.load(self.directory, self.digest)
                    self.assertEqual(1, docker.call_count)

    def test_packaged_runtime_imports_without_repository_or_site_packages(self):
        runtime = self.directory.parent / 'runtime'
        runtime.mkdir()
        for name in artifact.RUNTIME:
            target = runtime / name
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(artifact.ROOT / name, target)
        result = subprocess.run([sys.executable, '-I', '-S', '-c',
                                 'import sys; sys.path.insert(0,sys.argv[1]); import normalizer_service; '
                                 'assert normalizer_service.__file__.startswith(sys.argv[1])', str(runtime)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(0, result.returncode, result.stderr)


if __name__ == '__main__':
    unittest.main()
