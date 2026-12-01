"""Candidate integrity gates use only public code and artificial archives, never real exports."""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit import package_runtime as package
from password_audit.runtime_manifest import (RuntimeInputError, regular_bytes, strict_json,
    validate_manifest, verify_tree)
from password_audit import runtime_entry


class RuntimeBundleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        # macOS /var is an OS alias; use its already canonical parent for these owned fixtures.
        self.root = Path(self.temporary.name).resolve()
        self.lock = {'provider': 'Python Software Foundation', 'version': '3.14.10', 'architecture': 'AMD64',
            'archiveSha256': 'a' * 64, 'licenseSha256': hashlib.sha256(b'PUBLIC-SYNTHETIC-LICENSE').hexdigest()}
        self.runtime = {'runtime/' + name: b'PUBLIC-FAKE-RUNTIME' for name in (
            'python.exe', 'python314.dll', 'python314.zip', 'python314._pth', 'python3.dll',
            'one.pyd', 'two.pyd', 'three.pyd', 'four.dll', 'five.dll', 'six.dll')}
        self.runtime['runtime/LICENSE.txt'] = b'PUBLIC-SYNTHETIC-LICENSE'

    def candidate(self, name='candidate'):
        destination = self.root / name
        with patch.object(package, 'load_lock', return_value=(self.lock, 'b' * 64)), \
                patch.object(package, 'runtime_files', return_value=self.runtime), \
                patch('subprocess.run') as command:
            result = package.assemble(self.root / 'not-opened.zip', destination)
        command.assert_not_called()
        return destination, result

    def test_fresh_candidate_is_bound_to_all_files_and_unmet_gates_block_real_exports(self):
        destination, proof = self.candidate()
        manifest = verify_tree(destination, proof['manifestSha256'])
        self.assertFalse(proof['runtimeExecuted'])
        self.assertFalse(proof['downloads'])
        self.assertFalse(proof['readyForRealExports'])
        self.assertFalse(any(manifest['gates'].values()))
        self.assertNotIn('qualify_windows.py', json.dumps(manifest))
        self.assertNotIn('windows_probe.py', json.dumps(manifest))
        self.assertFalse(any('__pycache__' in p.parts for p in destination.rglob('*')))
        with patch.object(runtime_entry, 'verify_tree', return_value=manifest), \
                patch.object(runtime_entry, 'require_exact_process'), \
                patch('password_audit.session.main') as session:
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_release_gates_open$'):
                runtime_entry.main(['--run', '--manifest-sha256', proof['manifestSha256'],
                    '--organization-id', '00000000-0000-4000-8000-000000000001'])
        session.assert_not_called()

    def test_manifest_digest_must_come_from_outside_and_the_license_is_not_optional(self):
        destination, proof = self.candidate()
        for digest in ('', 'A' * 64, '0' * 64):
            with self.assertRaises(RuntimeInputError):
                verify_tree(destination, digest)
        (destination / 'runtime/LICENSE.txt').unlink()
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_unexpected_file$'):
            verify_tree(destination, proof['manifestSha256'])

    def test_changed_code_or_extra_startup_configuration_never_reaches_execution(self):
        destination, proof = self.candidate()
        source = destination / 'app/password_audit/engine.py'
        original = source.read_bytes()
        source.write_bytes(original + b'\n# PUBLIC-CORRUPTION\n')
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_file_digest_mismatch$'):
            verify_tree(destination, proof['manifestSha256'])
        source.write_bytes(original)
        (destination / 'runtime/sitecustomize.py').write_text('raise RuntimeError("PUBLIC-ONLY")')
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_unexpected_file$'):
            verify_tree(destination, proof['manifestSha256'])
        with self.assertRaises(RuntimeInputError):
            package.archive_bundle(destination, self.root / 'never.zip', proof['manifestSha256'])
        self.assertFalse((self.root / 'never.zip').exists())

    def test_closed_readiness_enums_and_canonical_unique_paths_cannot_be_coerced(self):
        destination, proof = self.candidate()
        original = verify_tree(destination, proof['manifestSha256'])
        mutations = [lambda m: m.update(readyForRealExports=True),
            lambda m: m['gates'].update(nativeConsoleQualified=1),
            lambda m: m['runtime'].update(architecture='ARM64'),
            lambda m: m['files'].update({'../escape.py': {'sha256': 'a' * 64, 'size': 1}}),
            lambda m: m['files'].update({'Runtime/python.exe': m['files']['runtime/python.exe']}),
            lambda m: m['files'].update({'runtime/unknown.py': {'sha256': 'a' * 64, 'size': True}}),
            lambda m: m['files'].update({'runtime/unknown.py': {'sha256': 'a' * 64, 'size': 1, 'ignored': True}})]
        for mutate in mutations:
            manifest = copy.deepcopy(original)
            mutate(manifest)
            with self.assertRaises(RuntimeInputError):
                validate_manifest(manifest)
        for raw in (b'{"same":1,"same":2}', b'{"x":NaN}', b'{"x":Infinity}', b'\xff'):
            with self.assertRaises(RuntimeInputError):
                strict_json(raw)

    def test_an_existing_candidate_and_archive_are_preserved(self):
        destination, proof = self.candidate()
        (destination / 'existing-marker').write_text('PUBLIC-KEEP')
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_fresh_output_required$'):
            package.assemble(self.root / 'not-read.zip', destination)
        self.assertEqual('PUBLIC-KEEP', (destination / 'existing-marker').read_text())
        archive = self.root / 'existing.zip'
        archive.write_bytes(b'PUBLIC-KEEP')
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_fresh_archive_required$'):
            package.archive_bundle(destination, archive, proof['manifestSha256'])
        self.assertEqual(b'PUBLIC-KEEP', archive.read_bytes())

    def test_two_public_candidate_archives_are_byte_identical_and_only_inventory_members_are_shipped(self):
        destination, proof = self.candidate()
        first, second = self.root / 'first.zip', self.root / 'second.zip'
        first_sha = package.archive_bundle(destination, first, proof['manifestSha256'])
        self.assertEqual(first_sha, package.archive_bundle(destination, second, proof['manifestSha256']))
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with zipfile.ZipFile(first) as archive:
            names = set(archive.namelist())
            self.assertIn('runtime/LICENSE.txt', names)
            self.assertIn('app/password_audit/tests/test_windows_native.py', names)
            self.assertFalse(any('site-packages' in n or 'pip' in n or n.endswith('.csv') for n in names))

    def test_a_write_failure_removes_only_the_new_partial_public_candidate(self):
        destination = self.root / 'failed'
        unrelated = self.root / 'unrelated.txt'
        unrelated.write_text('PUBLIC-KEEP')
        original_open, writes = Path.open, []

        def failing_open(path, mode='r', *args, **kwargs):
            if mode == 'xb':
                writes.append(path)
                if len(writes) == 4:
                    raise OSError('synthetic write failure with private path must not be printed')
            return original_open(path, mode, *args, **kwargs)

        with patch.object(package, 'load_lock', return_value=(self.lock, 'b' * 64)), \
                patch.object(package, 'runtime_files', return_value=self.runtime), \
                patch.object(Path, 'open', failing_open):
            with self.assertRaises(OSError):
                package.assemble(self.root / 'not-opened.zip', destination)
        self.assertFalse(destination.exists())
        self.assertEqual('PUBLIC-KEEP', unrelated.read_text())

    @unittest.skipIf(os.name == 'nt', 'Symlink fixture requires POSIX; native NTFS tests are separate')
    def test_links_hardlinks_and_unexpected_directories_are_not_followed(self):
        destination, proof = self.candidate()
        outside = self.root / 'outside-public.txt'
        outside.write_bytes(b'PUBLIC-OUTSIDE')
        (destination / 'runtime' / 'linked.py').symlink_to(outside)
        with self.assertRaises(RuntimeInputError):
            verify_tree(destination, proof['manifestSha256'])
        (destination / 'runtime/linked.py').unlink()
        (destination / 'runtime/extra-directory').mkdir()
        with self.assertRaises(RuntimeInputError):
            verify_tree(destination, proof['manifestSha256'])
        (destination / 'runtime/extra-directory').rmdir()
        original = destination / 'runtime/python3.dll'
        os.link(original, self.root / 'hardlink')
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_unsafe_file$'):
            regular_bytes(original)
        self.assertEqual(b'PUBLIC-OUTSIDE', outside.read_bytes())

    def test_archive_and_pe_drift_are_refused_without_loading_the_runtime(self):
        archive = self.root / 'bad.zip'
        archive.write_bytes(b'PUBLIC-NOT-THE-PSF-ARCHIVE')
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_archive_digest_mismatch$'):
            package.runtime_files(archive, {'archiveBytes': archive.stat().st_size,
                'archiveSha256': '0' * 64})
        bad_pe = bytearray(100)
        bad_pe[:2] = b'MZ'
        struct.pack_into('<I', bad_pe, 60, 70)
        bad_pe[70:74] = b'PE\0\0'
        struct.pack_into('<H', bad_pe, 74, 0xAA64)
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_amd64_pe_required$'):
            package.amd64_pe(bad_pe)
        struct.pack_into('<H', bad_pe, 74, 0x8664)
        package.amd64_pe(bad_pe)

    def test_foreign_or_inexact_process_is_refused_before_any_password_access(self):
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_exact_windows_x64_process_required$'):
            runtime_entry.require_exact_process(self.root, {'runtime': {'version': '0.0.0'}})

    def test_qualification_receipt_never_serializes_failure_tracebacks_or_synthetic_secrets(self):
        destination, proof = self.candidate()
        manifest = verify_tree(destination, proof['manifestSha256'])
        marker = 'SYNTHETIC-SECRET-PATH-ACCOUNT-MUST-NOT-LEAVE-QUALIFIER'

        class SyntheticQualification(unittest.TestCase):
            def test_synthetic_failure(self):
                raise RuntimeError(marker)

        suite = unittest.TestSuite([SyntheticQualification('test_synthetic_failure')])
        spec = MagicMock()
        with patch('password_audit.session.require_user_terminal'), \
                patch('importlib.util.spec_from_file_location', return_value=spec), \
                patch('importlib.util.module_from_spec', return_value=SimpleNamespace()), \
                patch('unittest.defaultTestLoader.loadTestsFromModule', return_value=suite), \
                patch.dict(os.environ, {'SIKKERHEIT_WINDOWS_NATIVE': 'original-value'}), \
                contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO()) as stderr:
            result = runtime_entry.qualify(destination, manifest, proof['manifestSha256'])
            self.assertEqual('original-value', os.environ['SIKKERHEIT_WINDOWS_NATIVE'])
        self.assertEqual(1, result['errors'])
        self.assertEqual(1, result['testsRun'])
        self.assertFalse(result['passed'])
        self.assertNotIn(marker, json.dumps(result) + stdout.getvalue() + stderr.getvalue())
        self.assertFalse(result['realExportsQualified'])
        self.assertFalse(result['resultTrust']['serverAssessmentApplied'])

    def test_qualification_stops_before_fixture_import_without_an_ordinary_user_console(self):
        with patch('password_audit.session.require_user_terminal', side_effect=ValueError('console-required')), \
                patch('importlib.util.spec_from_file_location') as load:
            with self.assertRaises(ValueError):
                runtime_entry.qualify(self.root, {}, 'a' * 64)
        load.assert_not_called()

    def test_validation_is_minimized_and_never_opens_exports_or_runs_native_tests(self):
        destination, proof = self.candidate()
        manifest = verify_tree(destination, proof['manifestSha256'])
        with patch.object(runtime_entry, 'verify_tree', return_value=manifest), \
                patch.object(runtime_entry, 'require_exact_process'), patch.object(runtime_entry, 'qualify') as qualify, \
                patch('password_audit.session.main') as session, contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(0, runtime_entry.main(['--verify-only', '--manifest-sha256', proof['manifestSha256']]))
        value = json.loads(stdout.getvalue())
        self.assertFalse(value['readyForRealExports'])
        self.assertFalse(value['serverAuthenticityProved'])
        self.assertNotIn(str(destination), stdout.getvalue())
        qualify.assert_not_called()
        session.assert_not_called()
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_invalid_arguments$'):
                runtime_entry.main(['--private-path-SYNTHETIC-NOT-LOGGED'])
        self.assertNotIn('SYNTHETIC-NOT-LOGGED', stderr.getvalue())

    def test_source_lock_cannot_silently_approve_a_dependency_or_change_publisher_and_version(self):
        lock, _ = package.load_lock()
        for field, changed in (('provider', 'another-publisher'), ('version', '3.14.5'),
                ('productionDependencyApproved', True), ('archiveUrl', 'https://another.invalid/runtime.zip'),
                ('archiveSha256', '1' * 64), ('licenseSha256', '2' * 64)):
            value = copy.deepcopy(lock)
            value[field] = changed
            with patch.object(package, 'regular_bytes', return_value=json.dumps(value).encode()):
                with self.assertRaisesRegex(RuntimeInputError, '^runtime_source_lock_invalid$'):
                    package.load_lock()

    def test_archive_path_traversal_is_refused_even_when_a_caller_rebinds_the_archive_digest(self):
        archive = self.root / 'malicious.zip'
        with zipfile.ZipFile(archive, 'x') as zipped:
            zipped.writestr('../escape.py', b'PUBLIC-ONLY')
        lock = {'archiveSha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
            'archiveBytes': archive.stat().st_size, 'entries': {'../escape.py': {'size': 11, 'sha256': 'a' * 64}}}
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_invalid_member$'):
            package.runtime_files(archive, lock)
        self.assertFalse((self.root.parent / 'escape.py').exists())

    def test_source_changes_after_verification_remove_the_partial_archive(self):
        destination, proof = self.candidate()
        archive = self.root / 'never-finished.zip'
        original_verify = package.verify_tree

        def change_after_verify(*args):
            result = original_verify(*args)
            (destination / 'app/password_audit/engine.py').write_bytes(b'PUBLIC-SYNTHETIC-DRIFT')
            return result

        with patch.object(package, 'verify_tree', change_after_verify):
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_candidate_changed_during_archive$'):
                package.archive_bundle(destination, archive, proof['manifestSha256'])
        self.assertFalse(archive.exists())

    @unittest.skipIf(os.name == 'nt', 'Rename of open ZIP is a POSIX fixture; native NTFS denies it')
    def test_archive_cleanup_does_not_unlink_a_replacement_file(self):
        destination, proof = self.candidate()
        archive = self.root / 'swapped.zip'

        def swap_and_fail(*args, **kwargs):
            archive.rename(self.root / 'owned-partial-moved.zip')
            archive.write_bytes(b'PUBLIC-KEEP-FOREIGN-INODE')
            raise OSError('PUBLIC-SYNTHETIC-WRITE-ERROR')

        with patch('zipfile.ZipFile.writestr', side_effect=swap_and_fail):
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_archive_cleanup_incomplete$'):
                package.archive_bundle(destination, archive, proof['manifestSha256'])
        self.assertEqual(b'PUBLIC-KEEP-FOREIGN-INODE', archive.read_bytes())


if __name__ == '__main__':
    unittest.main()
