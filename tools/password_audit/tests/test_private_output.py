import json
import os
from pathlib import Path
import subprocess
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.private_output import PrivateOutputs, write_private_json
from password_audit.readers import AuditInputError


@unittest.skipUnless(os.name == 'posix', 'POSIX output privacy; Windows has separate opt-in native tests')
class PrivateOutputTests(unittest.TestCase):
    def test_output_platform_guard_fails_before_file_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'result.json'
            outputs = PrivateOutputs({'result': target})
            with patch('password_audit.private_output.os.name', 'nt'):
                with self.assertRaisesRegex(AuditInputError, 'platform_file_privacy_not_qualified'): outputs.__enter__()
            self.assertFalse(target.exists())

    def test_new_outputs_are_private_and_existing_destination_rolls_back_only_new_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            existing, new = root / 'existing.json', root / 'new.json'
            existing.write_text('EXISTING-SYNTHETIC-CANARY')
            with self.assertRaises(FileExistsError):
                with PrivateOutputs({'first': new, 'second': existing}): pass
            self.assertFalse(new.exists())
            self.assertEqual('EXISTING-SYNTHETIC-CANARY', existing.read_text())
            write_private_json(new, {'synthetic': True})
            self.assertEqual(0o600, new.stat().st_mode & 0o777)
            self.assertEqual({'synthetic': True}, json.loads(new.read_text()))

    def test_fdopen_failure_closes_and_removes_new_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); first = root / 'first'; second = root / 'second'
            real_fdopen = os.fdopen
            calls = []
            def fail_second(descriptor, *args, **kwargs):
                calls.append(descriptor)
                if len(calls) == 2:
                    raise OSError('synthetic fdopen failure')
                return real_fdopen(descriptor, *args, **kwargs)
            with patch('password_audit.private_output.os.fdopen', side_effect=fail_second):
                with self.assertRaisesRegex(OSError, 'synthetic fdopen failure'):
                    with PrivateOutputs({'first': first, 'second': second}): pass
            self.assertEqual([], list(root.iterdir()))
            for descriptor in calls:
                with self.assertRaises(OSError): os.fstat(descriptor)

    def test_file_identity_failure_reports_incomplete_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'result'
            real_fstat = os.fstat
            def fail_regular(descriptor):
                info = real_fstat(descriptor)
                if stat.S_ISREG(info.st_mode):
                    raise OSError('synthetic fstat failure')
                return info
            with patch('password_audit.private_output.os.fstat', side_effect=fail_regular):
                with self.assertRaisesRegex(AuditInputError, 'output_cleanup_incomplete'):
                    with PrivateOutputs({'result': target}): pass
            self.assertEqual(b'', target.read_bytes())

    def test_links_and_duplicate_targets_never_overwrite_existing_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'target.json'
            target.write_text('SYNTHETIC-EXISTING-DATA')
            link = root / 'link.json'
            link.symlink_to(target)
            hard = root / 'hard.json'
            os.link(target, hard)
            for path in (link, hard, target):
                with self.assertRaises(FileExistsError): write_private_json(path, {'new': True})
            self.assertEqual('SYNTHETIC-EXISTING-DATA', target.read_text())
            with self.assertRaisesRegex(AuditInputError, 'distinct_output_paths_required'):
                PrivateOutputs({'first': target, 'second': target})

    def test_write_failure_interrupt_or_incomplete_operation_removes_own_outputs(self):
        for failure in (OSError('SYNTHETIC-PRIVATE-CANARY'), KeyboardInterrupt()):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                first, second = root / 'first.json', root / 'second.json'
                with self.assertRaises(type(failure)):
                    with PrivateOutputs({'first': first, 'second': second}) as outputs:
                        outputs.write('first', {'synthetic_username': 'SYNTHETIC-PRIVATE-CANARY'})
                        raise failure
                self.assertEqual([], list(root.iterdir()))
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'missing.json'
            with self.assertRaisesRegex(AuditInputError, 'incomplete_output_operation'):
                with PrivateOutputs({'result': target}): pass
            self.assertFalse(target.exists())

    def test_output_replaced_during_failure_is_not_deleted_and_cleanup_failure_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target, moved = root / 'result.json', root / 'moved.json'
            with self.assertRaisesRegex(AuditInputError, '^output_cleanup_incomplete$'):
                with PrivateOutputs({'result': target}) as outputs:
                    outputs.write('result', {'synthetic': True})
                    target.rename(moved)
                    target.write_text('UNRELATED-SYNTHETIC-FILE')
                    raise OSError('INTERNAL-ERROR-NOT-ECHOED')
            self.assertEqual('UNRELATED-SYNTHETIC-FILE', target.read_text())
            self.assertEqual({'synthetic': True}, json.loads(moved.read_text()))

    def test_second_directory_change_cleans_both_owned_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); first = root / 'first'; second = root / 'second'
            first.mkdir(mode=0o700); second.mkdir(mode=0o700)
            with self.assertRaisesRegex(AuditInputError, 'output_directory_changed'):
                with PrivateOutputs({'first': first / 'result', 'second': second / 'result'}) as output:
                    output.write('first', {'synthetic': True})
                    output.write('second', {'synthetic': True})
                    second.rename(root / 'moved')
                    second.mkdir(mode=0o700)
            self.assertFalse((first / 'result').exists())
            self.assertFalse((root / 'moved/result').exists())

    def test_renamed_output_is_reported_as_incomplete_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); target = root / 'result.json'; moved = root / 'moved.json'
            with self.assertRaisesRegex(AuditInputError, 'output_cleanup_incomplete'):
                with PrivateOutputs({'result': target}) as output:
                    output.write('result', {'synthetic': True})
                    target.rename(moved)
                    raise OSError('synthetic failure')
            self.assertTrue(moved.exists())

    def test_unlinked_output_is_already_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'result.json'
            with self.assertRaisesRegex(OSError, 'synthetic failure'):
                with PrivateOutputs({'result': target}) as output:
                    output.write('result', {'synthetic': True})
                    target.unlink()
                    raise OSError('synthetic failure')
            self.assertFalse(target.exists())

    def test_shared_or_linked_output_directory_is_refused_before_creating_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); shared = root / 'shared'; shared.mkdir(mode=0o777); shared.chmod(0o777)
            with self.assertRaisesRegex(AuditInputError, 'unsafe_output_directory'):
                write_private_json(shared / 'result.json', {'synthetic': True})
            self.assertEqual([], list(shared.iterdir()))
            private = root / 'private'; private.mkdir(mode=0o700)
            alias = root / 'alias'; alias.symlink_to(private, target_is_directory=True)
            with self.assertRaisesRegex(AuditInputError, 'unsafe_output_directory'):
                write_private_json(alias / 'result.json', {'synthetic': True})
            self.assertEqual([], list(private.iterdir()))

    def test_directory_made_writable_during_operation_is_rejected_and_cleaned(self):
        for change_before_write in (True, False):
            with self.subTest(change_before_write=change_before_write), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); target = root / 'result.json'
                with self.assertRaisesRegex(AuditInputError, 'unsafe_output_directory'):
                    with PrivateOutputs({'result': target}) as output:
                        if change_before_write:
                            root.chmod(0o777)
                        output.write('result', {'synthetic': True})
                        root.chmod(0o777)
                self.assertFalse(target.exists())

    def test_directory_acl_becoming_unverifiable_at_completion_cleans_output(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'result.json'
            outputs = PrivateOutputs({'result': target})
            outputs.__enter__()
            outputs.write('result', {'synthetic': True})
            def check_acl(descriptor):
                if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                    raise AuditInputError('input_acl_unverifiable')
            with patch('password_audit.private_output.no_extended_acl', side_effect=check_acl):
                with self.assertRaisesRegex(AuditInputError, 'input_acl_unverifiable'):
                    outputs.__exit__(None, None, None)
            self.assertFalse(target.exists())

    def test_swapped_output_directory_does_not_delete_other_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); original = root / 'out'; original.mkdir(mode=0o700)
            moved = root / 'moved'; target = original / 'result.json'
            with self.assertRaisesRegex(AuditInputError, 'output_directory_changed'):
                with PrivateOutputs({'result': target}) as output:
                    output.write('result', {'synthetic': True})
                    original.rename(moved)
                    original.mkdir(mode=0o700)
                    target.write_text('unrelated')
            self.assertEqual('unrelated', target.read_text())
            self.assertFalse((moved / 'result.json').exists())

    def test_cannot_write_through_acl_inspection_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'result.json'
            with patch('password_audit.private_output.no_extended_acl', side_effect=AuditInputError('input_acl_unverifiable')):
                with self.assertRaisesRegex(AuditInputError, 'input_acl_unverifiable'): write_private_json(target, {'synthetic': True})
            self.assertFalse(target.exists())

    @unittest.skipUnless(sys.platform == 'darwin', 'Actual inherited Darwin ACL on own temporary directory')
    def test_inherited_macos_acl_is_rejected_before_any_output_content_is_written(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'result.json'
            subprocess.run(['/bin/chmod', '+a', 'everyone allow read,file_inherit', str(root)], check=True, capture_output=True)
            try:
                with self.assertRaisesRegex(AuditInputError, 'extended_input_acl_not_allowed'):
                    write_private_json(target, {'synthetic_username': 'SYNTHETIC-PRIVATE-CANARY'})
                self.assertFalse(target.exists())
            finally:
                subprocess.run(['/bin/chmod', '-N', str(root)], check=True, capture_output=True)


if __name__ == '__main__':
    unittest.main()
