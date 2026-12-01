"""Real private JSON I/O around the offline qualifier; no API calls or real inventory."""
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from qualify_sources import main
from test_source_qualification import AT, fixture


@unittest.skipUnless(os.name == 'posix', 'POSIX descriptor and ACL fixtures; Windows qualification is separate')
class QualificationCliTests(unittest.TestCase):
    def inputs(self, folder):
        data = fixture(); args = []
        for name, content in zip(('scope', 'atera', 'native'), data):
            path = folder / (name + '.json')
            path.write_text(json.dumps(content)); path.chmod(0o600)
            args += ['--' + name, str(path)]
        return args + ['--as-of', AT], data

    def test_valid_bundle_is_private_and_contains_provenance_without_claiming_security_results(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary); args, _ = self.inputs(folder); output = folder / 'result.json'
            with contextlib.redirect_stdout(io.StringIO()): code = main(args + ['--output', str(output)])
            self.assertEqual(code, 0)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            result = json.loads(output.read_text())
            self.assertTrue(result['advisoryOnly']); self.assertFalse(result['changesApplied'])
            self.assertIsNone(result['assessmentResult'])
            self.assertEqual(set(result['inputSha256']), {'scope', 'atera', 'native'})

    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary); args, _ = self.inputs(folder); output = folder / 'result.json'
            output.write_text('existing user content'); output.chmod(0o600)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = main(args + ['--output', str(output)])
            self.assertEqual(code, 1)
            self.assertEqual(output.read_text(), 'existing user content')

    def test_identity_error_does_not_log_source_value_or_create_partial_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary); args, data = self.inputs(folder); output = folder / 'result.json'
            marker = 'private-source-value-do-not-log'
            data[1]['devices'][0]['deviceGuid'] = marker
            (folder / 'atera.json').write_text(json.dumps(data[1]))
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(args + ['--output', str(output)])
            self.assertEqual(code, 1); self.assertFalse(output.exists())
            self.assertNotIn(marker, stdout.getvalue() + stderr.getvalue())


if __name__ == '__main__': unittest.main()
