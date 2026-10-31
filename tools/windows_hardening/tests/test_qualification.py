import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from catalog import InvalidReference
import qualify


class QualificationSafetyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='sk-hardening-'); self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.value = {'identifier': 'a'*32, 'windowsRoot': 'C:\\ProgramData\\SikkerheitLabAccess\\hardening-ref-' + 'a'*32,
            'taskName': 'Sikkerheit-Hardening-Ref-' + 'a'*32, 'createdAt': '2026-10-30T07:00:00Z',
            'nativeBuilds': [19045], 'configurationWritesAllowed': False, 'archiveSha256': 'b'*64}
        self.write()

    def write(self): (self.work/'profile.json').write_text(json.dumps(self.value))

    def test_profile_cannot_inject_commands_or_select_a_foreign_path_task_or_os(self):
        for field, bad in [('windowsRoot', "C:\\'; Stop-Service x; '"), ('taskName', 'ForeignTask'),
                           ('identifier', '../other'), ('archiveSha256', "';command"), ('nativeBuilds', [26100]),
                           ('configurationWritesAllowed', True)]:
            original = self.value[field]; self.value[field] = bad; self.write()
            with self.subTest(field=field), self.assertRaises(InvalidReference): qualify.profile(self.work)
            self.value[field] = original

    def test_live_fetch_never_reads_outputs_or_touches_the_remote_task(self):
        for state in ({'workerCount': 1, 'taskState': 'Ready', 'hasRun': True},
                      {'workerCount': 0, 'taskState': 'Running', 'hasRun': True},
                      {'workerCount': 0, 'taskState': 'Ready', 'hasRun': False}):
            with patch('qualify.status', return_value=state), patch('qualify.shell') as shell:
                with self.assertRaisesRegex(InvalidReference, 'still_live'): qualify.fetch(self.work)
                shell.assert_not_called()

    def test_cleanup_requires_evidence_and_refuses_a_running_task(self):
        with patch('qualify.shell') as shell:
            with self.assertRaisesRegex(InvalidReference, 'verified_evidence'): qualify.cleanup(self.work)
            shell.assert_not_called()
        (self.work/'fetched.json').write_text('{}')
        with patch('qualify.status', return_value={'workerCount': 1, 'taskState': 'Running'}), patch('qualify.shell') as shell:
            with self.assertRaisesRegex(InvalidReference, 'live_reference'): qualify.cleanup(self.work)
            shell.assert_not_called()

    def test_changed_package_is_refused_before_network_or_directory_creation(self):
        (self.work/'package.zip').write_bytes(b'changed')
        with patch('qualify.shell') as shell:
            with self.assertRaisesRegex(InvalidReference, 'local_package_changed'): qualify.start(self.work)
            shell.assert_not_called()


if __name__ == '__main__': unittest.main()
