import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from containers import ExecutionFailure
from nuclei_adapter.registry import InvalidNucleiInput
import nuclei_qualify

IMAGE = 'sha256:' + 'a' * 64
CONFIG = 'sha256:' + 'b' * 64
CONTAINER = 'c' * 64
OWNER = uuid.UUID('3bf18cd0-47b5-498d-94f4-f3449f488225')
CANARY = 'SYNTHETIC_PRIVATE_STDERR_DO_NOT_EXPORT_9b2623'


class QualificationOwnershipTests(unittest.TestCase):
    def daemon(self, foreign=False):
        calls = []
        def docker(args, **kwargs):
            calls.append(args)
            if args[:2] == ['image', 'inspect']:
                return json.dumps([{'Id': CONFIG, 'Architecture': 'amd64', 'Os': 'linux'}]).encode()
            if args[0] == 'create': return CONTAINER.encode()
            if args[0] == 'inspect':
                return json.dumps([{'Name': '/sikkerheit-nuclei-qualification-' + OWNER.hex,
                    'Image': CONFIG, 'Config': {'User': '65532:65532',
                        'Labels': {'sikkerheit.nuclei.qualification': 'foreign' if foreign else OWNER.hex}},
                    'HostConfig': {'NetworkMode': 'none', 'ReadonlyRootfs': True, 'CapDrop': ['ALL']},
                    'State': {'Running': False, 'ExitCode': 0}, 'Mounts': []}]).encode()
            if args[0] == 'ps': return CONTAINER.encode()
            if args[:2] == ['rm', '--force']: return b''
            raise AssertionError(args)
        return docker, calls

    def test_even_cleanup_cannot_remove_a_container_with_a_foreign_owner(self):
        daemon, calls = self.daemon(foreign=True)
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(nuclei_qualify, 'docker', side_effect=daemon), \
                patch.object(nuclei_qualify.uuid, 'uuid4', return_value=OWNER), \
                patch.object(nuclei_qualify, 'bounded', side_effect=ExecutionFailure('timeout')):
            output = Path(temporary) / 'attempt'
            with self.assertRaises(ExecutionFailure): nuclei_qualify.qualify(IMAGE, output)
            self.assertFalse(any(args[0] == 'rm' for args in calls))
            self.assertFalse((output / 'cleanup.json').exists())

    def test_timeout_leaves_durable_owner_then_removes_only_its_container_without_raw_output(self):
        daemon, calls = self.daemon()
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(nuclei_qualify, 'docker', side_effect=daemon), \
                patch.object(nuclei_qualify.uuid, 'uuid4', return_value=OWNER), \
                patch.object(nuclei_qualify, 'bounded', side_effect=ExecutionFailure(CANARY)):
            output = Path(temporary) / 'attempt'
            with self.assertRaises(ExecutionFailure): nuclei_qualify.qualify(IMAGE, output)
            self.assertTrue(json.loads((output / 'cleanup.json').read_text())['ownedContainerAbsent'])
            self.assertEqual(OWNER.hex, json.loads((output / 'owner.json').read_text())['owner'])
            self.assertEqual([['rm', '--force', CONTAINER]], [args for args in calls if args[0] == 'rm'])
            self.assertNotIn(CANARY, ''.join(p.read_text() for p in output.iterdir()))

    def test_failed_fixture_and_stderr_never_become_a_qualified_receipt_or_raw_artifact(self):
        daemon, calls = self.daemon()
        measured = {'code': 0, 'stdout': json.dumps({'passed': False, 'data': CANARY}).encode(),
                    'stderr': CANARY.encode()}
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(nuclei_qualify, 'docker', side_effect=daemon), \
                patch.object(nuclei_qualify.uuid, 'uuid4', return_value=OWNER), \
                patch.object(nuclei_qualify, 'bounded', return_value=measured):
            output = Path(temporary) / 'attempt'
            with self.assertRaises(ExecutionFailure): nuclei_qualify.qualify(IMAGE, output)
            self.assertFalse((output / 'result.json').exists())
            self.assertNotIn(CANARY, ''.join(p.read_text() for p in output.iterdir()))

    def test_mutable_images_reused_work_and_extra_fixture_files_are_refused_before_launch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(nuclei_qualify, 'docker') as docker:
                with self.assertRaises(InvalidNucleiInput): nuclei_qualify.qualify('nuclei:latest', root / 'attempt')
                with self.assertRaises(InvalidNucleiInput): nuclei_qualify.qualify(IMAGE, root)
                fixtures = root / 'fixtures'; fixtures.mkdir()
                for name in ('cert.pem', 'key.pem', 'unrelated-secret'): (fixtures / name).write_text(CANARY)
                with self.assertRaises(InvalidNucleiInput): nuclei_qualify.qualify(IMAGE, root / 'attempt2', fixtures)
                docker.assert_not_called()


if __name__ == '__main__': unittest.main()
