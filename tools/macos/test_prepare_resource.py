import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('prepare_resource', Path(__file__).with_name('prepare_resource.py'))
PREPARE = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(PREPARE)


class SamplerBundleRefusals(unittest.TestCase):
    def test_foreign_link_is_refused_before_copying(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); sampler = root / 'sampler'; sampler.mkdir()
            (sampler / 'foreign').symlink_to('/etc/passwd')
            inspection = root / 'inspection.json'; inspection.write_text(json.dumps({'passed': True, 'runtime': 'osx-arm64'}))
            stage = root / 'stage.json'; stage.write_text(json.dumps({'hostname': 'lab.local', 'remote': '/private/tmp/sikkerheit-acceptance-'+'a'*32}))
            output = root / 'output'
            with self.assertRaisesRegex(ValueError, 'Linked'):
                PREPARE.prepare(sampler, inspection, stage, output)
            self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
