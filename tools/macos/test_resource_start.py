import importlib.util
from pathlib import Path
import unittest
import tempfile
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('resource_start', Path(__file__).with_name('resource_start.py'))
RESOURCE = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(RESOURCE)


class ConcurrentSamplerReads(unittest.TestCase):
    def test_reader_waits_for_complete_jsonl_record(self):
        self.assertEqual(RESOURCE.complete_rows(b'{"samples":1}\n{"samples":'), [b'{"samples":1}'])
        self.assertEqual(RESOURCE.complete_rows(b'{"samples":'), [])
        self.assertEqual(RESOURCE.complete_rows(b'{"samples":1}\n'), [b'{"samples":1}'])

    def test_resource_export_excludes_database_and_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); private = root / 'evidence'; private.mkdir()
            for name in ('agent.dll', 'pilot-samples.jsonl', 'pilot-resource-receipt.json', 'agent.db', 'enrollment.key'):
                (private / name).write_bytes(b'fixture')
            public = root / 'public'; public.mkdir()
            with patch.object(RESOURCE, 'Path', return_value=public):
                RESOURCE.export_resource_evidence(root, 'fixture')
            self.assertEqual({p.name for p in (public / 'evidence').iterdir()},
                             {'agent.dll', 'pilot-samples.jsonl', 'pilot-resource-receipt.json', 'sha256.json'})


if __name__ == '__main__':
    unittest.main()
