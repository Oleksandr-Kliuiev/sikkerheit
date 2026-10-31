import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import InvalidTool
import execute


class ContainerOwnershipTests(unittest.TestCase):
    def record(self, work):
        (work/'owner.json').write_text(json.dumps({'owner': 'a'*32, 'name': 'sikkerheit-security-ci-'+'a'*32,
            'image': 'sha256:'+'b'*64, 'imageConfig': 'sha256:'+'c'*64, 'mode': 'sbom'}))

    def test_foreign_owner_name_or_image_is_never_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp); self.record(work)
            actual = {'Name': '/sikkerheit-security-ci-'+'a'*32, 'Image': 'sha256:'+'c'*64,
                'Config': {'Labels': {'sikkerheit.security-ci.owner': 'a'*32}}}
            cases = [actual | {'Name': '/foreign'}, actual | {'Image': 'sha256:'+'d'*64},
                actual | {'Config': {'Labels': {'sikkerheit.security-ci.owner': 'different'}}}]
            for changed in cases:
                with (patch('execute.bounded', return_value={'code': 0, 'stdout': ('e'*64+'\n').encode(), 'stderr': b''}) as command,
                        patch('execute.docker_json', return_value=[changed])):
                    with self.assertRaisesRegex(InvalidTool, 'foreign_container'): execute.cleanup(work)
                    self.assertEqual(1, command.call_count)

    def test_missing_owned_container_requires_no_mutation_but_daemon_errors_are_not_hidden(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp); self.record(work)
            with patch('execute.bounded', return_value={'code': 0, 'stdout': b'', 'stderr': b''}) as command:
                self.assertTrue(execute.cleanup(work)['ownedContainerAbsent']); self.assertEqual(1, command.call_count)
            with patch('execute.bounded', return_value={'code': 1, 'stdout': b'', 'stderr': b'daemon unavailable'}):
                with self.assertRaisesRegex(InvalidTool, 'lookup_failed'): execute.cleanup(work)


if __name__ == '__main__': unittest.main()
