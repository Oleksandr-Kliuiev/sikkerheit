"""Exercise the real shared bounded process helper; no scanner/network or live repository edits."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execute import bounded
import inputs
from prepare import InvalidTool
from profiles import scanner_argv


@unittest.skipIf(os.name == 'nt', 'CI Git process controller is POSIX; Windows agent qualification is separate')
class BoundedGitProcessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.bin = self.root/'bin'; self.bin.mkdir()
        self.pid = self.root/'child.pid'; self.finished = self.root/'finished.txt'

    def fake_git(self, body):
        program = self.bin/'git'
        program.write_text('#!' + sys.executable + '\nimport os, sys, time, json\n'
            + 'from pathlib import Path\n' + f'Path({str(self.pid)!r}).write_text(str(os.getpid()))\n'
            + body + '\n' + f'Path({str(self.finished)!r}).write_text("finished")\n')
        program.chmod(0o700)

    def assert_reaped(self):
        pid = int(self.pid.read_text())
        with self.assertRaises(ProcessLookupError): os.kill(pid, 0)

    def test_streaming_overflow_kills_and_reaps_before_the_child_can_finish_or_print_private_stderr(self):
        self.fake_git('sys.stderr.write("SYNTHETIC-PRIVATE-ERROR-MUST-NOT-LEAVE-BOUNDARY\\n");sys.stderr.flush()\n'
            'for _ in range(10000): os.write(1, b"x" * 65536)')
        started = time.monotonic()
        with patch.dict(os.environ, {'PATH': str(self.bin)}), contextlib.redirect_stdout(io.StringIO()) as stdout, \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaisesRegex(InvalidTool, '^local_git_snapshot_failed$'):
                inputs.git(self.root, 'synthetic-overflow', maximum=1024, timeout=5)
        self.assertLess(time.monotonic()-started, 3)
        self.assertFalse(self.finished.exists()); self.assert_reaped()
        self.assertEqual('', stdout.getvalue()+stderr.getvalue())

    def test_deadline_kills_and_reaps_a_live_child_with_no_completed_output(self):
        self.fake_git('time.sleep(20)')
        started = time.monotonic()
        with patch.dict(os.environ, {'PATH': str(self.bin)}):
            with self.assertRaisesRegex(InvalidTool, '^local_git_snapshot_failed$'):
                inputs.git(self.root, 'synthetic-stall', maximum=1024, timeout=1)
        self.assertLess(time.monotonic()-started, 3)
        self.assertFalse(self.finished.exists()); self.assert_reaped()

    def test_clean_environment_is_forwarded_to_the_shared_helper_and_git_never_inherits_tokens_or_user_config(self):
        self.fake_git('print(json.dumps({"keys":sorted(os.environ),"global":os.environ.get("GIT_CONFIG_GLOBAL"),'
            '"system":os.environ.get("GIT_CONFIG_NOSYSTEM"),"replace":os.environ.get("GIT_NO_REPLACE_OBJECTS")}))')
        with patch.dict(os.environ, {'PATH': str(self.bin), 'GH_TOKEN': 'SYNTHETIC-NOT-A-CREDENTIAL',
                'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'credential.helper',
                'GIT_CONFIG_VALUE_0': 'SYNTHETIC-NOT-EXECUTED', 'HOME': str(self.root/'not-read')}):
            result = json.loads(inputs.git(self.root, 'synthetic-environment'))
        self.assertNotIn('GH_TOKEN', result['keys']); self.assertNotIn('HOME', result['keys'])
        self.assertNotIn('GIT_CONFIG_COUNT', result['keys']); self.assertNotIn('GIT_CONFIG_VALUE_0', result['keys'])
        self.assertEqual('/dev/null', result['global']); self.assertEqual('1', result['system'])
        self.assertEqual('1', result['replace'])

    def test_original_shared_helper_callers_keep_inherited_environment_unless_they_supply_an_explicit_environment(self):
        code = 'import os;print(os.environ.get("SIKKERHEIT_SYNTHETIC_ENV","absent"))'
        with patch.dict(os.environ, {'SIKKERHEIT_SYNTHETIC_ENV': 'synthetic'}):
            inherited = bounded([sys.executable, '-I', '-c', code])
            sanitized = bounded([sys.executable, '-I', '-c', code], env={})
        self.assertEqual(b'synthetic\n', inherited['stdout'])
        self.assertEqual(b'absent\n', sanitized['stdout'])

    def test_callers_cannot_remove_the_git_time_or_output_bound(self):
        for options in ({'timeout': 0}, {'timeout': 121}, {'maximum': 0}, {'maximum': 65*1024*1024},
                {'maximum': True}, {'timeout': True}):
            with self.assertRaisesRegex(InvalidTool, '^bounded_local_git_required$'):
                inputs.git(self.root, 'not-executed', **options)
        args = scanner_argv('git-history')
        options = next(value for value in args if value.startswith('--log-opts='))
        self.assertIn('--diff-merges=first-parent', options)
        self.assertIn('--all HEAD ', options)
        self.assertIn('--no-ext-diff', options); self.assertIn('--no-textconv', options)


if __name__ == '__main__': unittest.main()
