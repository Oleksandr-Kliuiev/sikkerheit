"""Durable ownership, lock exclusion and refusal to destroy unowned sockets/containers."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from normalizer_state import ControllerState, ProtocolFailure

IMAGE = 'sha256:' + 'a' * 64
OLD = '1' * 32
NEW = '2' * 32
CID = '3' * 64


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sk-state-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.endpoint = self.root / 'runner.sock'
        self.directory = self.root / 'state'

    def owner(self, identity=OLD):
        return ControllerState(self.directory, self.endpoint, identity, [IMAGE])

    def test_exclusive_lock_prevents_a_second_controller_from_touching_active_resources(self):
        with self.owner() as first, socket.socket(socket.AF_UNIX) as listener:
            first.bind(listener)
            inode = self.endpoint.stat().st_ino
            with patch('normalizer_state.docker') as docker, self.assertRaises(BlockingIOError):
                with self.owner(NEW): pass
            docker.assert_not_called()
            self.assertEqual(inode, self.endpoint.stat().st_ino)

    def test_socket_inode_is_journaled_before_atomic_publication_and_recovered_after_crash(self):
        with self.owner() as first, socket.socket(socket.AF_UNIX) as listener:
            first.bind(listener)
            journal = json.loads((self.directory / 'owner.json').read_text())
            self.assertEqual(self.endpoint.stat().st_ino, journal['socket']['inode'])
            self.assertFalse(Path(journal['socket']['temporary']).exists())
            self.assertEqual(0o660, self.endpoint.stat().st_mode & 0o777)
        with patch('normalizer_state.docker', return_value=b'') as docker, self.owner(NEW):
            self.assertFalse(self.endpoint.exists())
        self.assertIn('label=sikkerheit.external.controller=' + OLD, docker.call_args.args[0])

    def test_temporary_socket_before_publication_is_also_recovered(self):
        with self.owner() as first, socket.socket(socket.AF_UNIX) as listener:
            first.bind(listener)
            journal = json.loads((self.directory / 'owner.json').read_text())
            self.endpoint.rename(journal['socket']['temporary'])
        with patch('normalizer_state.docker', return_value=b''), self.owner(NEW):
            self.assertFalse(Path(journal['socket']['temporary']).exists())

    def test_unowned_or_replaced_path_is_never_unlinked(self):
        with self.owner() as first, socket.socket(socket.AF_UNIX) as listener:
            first.bind(listener)
        self.endpoint.unlink(); self.endpoint.write_text('unrelated')
        with patch('normalizer_state.docker') as docker, self.assertRaisesRegex(ProtocolFailure, 'unowned_socket_path'):
            with self.owner(NEW): pass
        docker.assert_not_called(); self.assertEqual('unrelated', self.endpoint.read_text())

    def test_first_start_cannot_replace_an_existing_socket(self):
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(self.endpoint))
            with self.assertRaisesRegex(ProtocolFailure, 'unowned_socket_path'):
                with self.owner(): pass
            self.assertTrue(self.endpoint.exists())

    def test_private_state_and_journal_cannot_be_symlinks_or_group_readable(self):
        with self.owner(): pass
        journal = self.directory / 'owner.json'
        journal.chmod(0o640)
        with self.assertRaisesRegex(ProtocolFailure, 'private_owner_journal_required'):
            with self.owner(NEW): pass
        journal.chmod(0o600); self.directory.chmod(0o750)
        with self.assertRaisesRegex(ProtocolFailure, 'private_state_directory_required'):
            with self.owner(NEW): pass
        self.directory.chmod(0o700)
        moved = self.root / 'outside'; journal.rename(moved); journal.symlink_to(moved)
        with self.assertRaises(OSError):
            with self.owner(NEW): pass

    def test_only_the_exact_recorded_controller_image_and_isolation_can_be_reaped(self):
        with self.owner(): pass
        original = {'Id': CID, 'Config': {'Image': IMAGE, 'User': '65532:65532',
                    'Labels': {'sikkerheit.external.controller': OLD}},
                    'HostConfig': {'NetworkMode': 'none', 'Privileged': False, 'ReadonlyRootfs': True}}
        for fault in ('controller', 'image', 'network', 'privileged', 'valid'):
            value = json.loads(json.dumps(original))
            if fault == 'controller': value['Config']['Labels']['sikkerheit.external.controller'] = NEW
            if fault == 'image': value['Config']['Image'] = 'sha256:' + 'b' * 64
            if fault == 'network': value['HostConfig']['NetworkMode'] = 'host'
            if fault == 'privileged': value['HostConfig']['Privileged'] = True
            calls = []
            def docker(args, **_):
                calls.append(args)
                if args[0] == 'ps': return (CID + '\n').encode()
                if args[0] == 'inspect': return json.dumps([value]).encode()
                return b''
            with self.subTest(fault=fault), patch('normalizer_state.docker', side_effect=docker):
                if fault == 'valid':
                    with self.owner(NEW): pass
                    self.assertEqual(['rm', '--force', CID], calls[-1])
                else:
                    with self.assertRaisesRegex(ProtocolFailure, 'unowned_controller_container'):
                        with self.owner(NEW): pass
                    self.assertFalse(any(c[0] == 'rm' for c in calls))

    def test_ambiguous_container_ownership_fails_without_cleanup(self):
        with self.owner(): pass
        with patch('normalizer_state.docker', return_value=(CID + '\n' + '4' * 64).encode()) as docker:
            with self.assertRaisesRegex(ProtocolFailure, 'ambiguous_controller_containers'):
                with self.owner(NEW): pass
            self.assertEqual(1, docker.call_count)

    def test_corrupt_or_wrong_endpoint_metadata_never_reaches_docker(self):
        with self.owner(): pass
        path = self.directory / 'owner.json'; original = path.read_bytes()
        value = json.loads(original)
        variants = [b'{', original[:-1] + b',"controller":"duplicate"}',
                    json.dumps({**value, 'endpoint': '/unrelated/socket'}).encode(),
                    json.dumps({**value, 'extra': 'unknown'}).encode()]
        for data in variants:
            path.write_bytes(data)
            with self.subTest(data=data[:30]), patch('normalizer_state.docker') as docker:
                with self.assertRaises((ProtocolFailure, ValueError)):
                    with self.owner(NEW): pass
                docker.assert_not_called()

    def test_lock_symlink_and_fifo_are_rejected_without_touching_target(self):
        with self.owner(): pass
        path = self.directory / 'controller.lock'; path.unlink()
        outside = self.root / 'unrelated'; outside.write_bytes(b'unchanged')
        path.symlink_to(outside)
        with self.assertRaises(OSError):
            with self.owner(NEW): pass
        self.assertEqual(b'unchanged', outside.read_bytes())
        path.unlink(); os.mkfifo(path, 0o600)
        with self.assertRaisesRegex(ProtocolFailure, 'private_owner_lock_required'):
            with self.owner(NEW): pass


if __name__ == '__main__':
    unittest.main()
