"""Transport namespaces, inode ownership and live-controller exclusion; no daemon is required."""
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from normalizer_state import ControllerState, ProtocolFailure
from transport_state import TransportState
from transport_tunnel.broker import Broker, Endpoint, Limits

IMAGE = 'sha256:' + 'a' * 64
OLD, NEW, CID = '1' * 32, '2' * 32, '3' * 64


class TransportOwnershipTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='sk-t-owner-', dir='/private/tmp' if Path('/private/tmp').is_dir() else '/tmp')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name); self.endpoint = self.root / 'b.sock'; self.directory = self.root / 'state'

    def state(self, instance=OLD):
        return TransportState(self.directory, self.endpoint, instance, IMAGE)

    def test_broker_socket_is_durable_before_container_execution_and_only_one_execution_can_hold_it(self):
        with self.state() as owner, Broker(self.endpoint, Endpoint('127.0.0.1', 12345, True),
                limits=Limits(), authorize=lambda: True, reserve_connection=lambda: True,
                container_socket=True, owner=owner):
            self.assertEqual(0o666, self.endpoint.stat().st_mode & 0o777)
            row = json.loads((self.directory / 'owner.json').read_text())
            self.assertEqual('sikkerheit-transport-owner-v1', row['schemaVersion'])
            self.assertEqual(self.endpoint.stat().st_ino, row['socket']['inode'])
            self.assertEqual('sikkerheit.transport.owned=' + OLD, owner.acquire_execution(IMAGE, self.endpoint))
            with self.assertRaisesRegex(ProtocolFailure, 'transport_execution_active'):
                owner.acquire_execution(IMAGE, self.endpoint)
            owner.release_execution()
        self.assertFalse(self.endpoint.exists())

    def test_inactive_unbound_wrong_image_and_wrong_endpoint_are_refused(self):
        owner = self.state()
        with self.assertRaisesRegex(ProtocolFailure, 'transport_owner_not_bound'):
            owner.acquire_execution(IMAGE, self.endpoint)
        with owner, socket.socket(socket.AF_UNIX) as listener:
            with self.assertRaisesRegex(ProtocolFailure, 'transport_owner_not_bound'):
                owner.acquire_execution(IMAGE, self.endpoint)
            owner.bind_broker(listener, self.endpoint)
            for image, endpoint in [('sha256:' + 'b' * 64, self.endpoint), (IMAGE, self.root / 'foreign')]:
                with self.assertRaisesRegex(ProtocolFailure, 'transport_owner_not_bound'):
                    owner.acquire_execution(image, endpoint)

    def test_normalizer_and_transport_cannot_recover_each_others_journal(self):
        with self.state(): pass
        with patch('normalizer_state.docker') as docker:
            with self.assertRaisesRegex(ProtocolFailure, 'invalid_owner_journal'):
                with ControllerState(self.directory, self.endpoint, NEW, [IMAGE]): pass
            docker.assert_not_called()

    def test_recovery_uses_transport_label_and_reaps_only_verified_image_and_isolation(self):
        for fault in ('none', 'image', 'label', 'network', 'readonly', 'user'):
            with self.subTest(fault=fault):
                with patch('normalizer_state.docker', return_value=b''), self.state(): pass
                value = {'Id': CID, 'Config': {'Image': IMAGE, 'User': '65532:65532',
                    'Labels': {'sikkerheit.transport.owned': OLD}},
                    'HostConfig': {'NetworkMode': 'none', 'Privileged': False, 'ReadonlyRootfs': True}}
                if fault == 'image': value['Config']['Image'] = 'sha256:' + 'b' * 64
                if fault == 'label': value['Config']['Labels'] = {'sikkerheit.external.controller': OLD}
                if fault == 'network': value['HostConfig']['NetworkMode'] = 'host'
                if fault == 'readonly': value['HostConfig']['ReadonlyRootfs'] = False
                if fault == 'user': value['Config']['User'] = '0:0'
                calls = []
                def docker(args, **_):
                    calls.append(args)
                    if args[0] == 'ps': return (CID + '\n').encode()
                    if args[0] == 'inspect': return json.dumps([value]).encode()
                    return b''
                with patch('normalizer_state.docker', side_effect=docker):
                    if fault == 'none':
                        with self.state(NEW): pass
                        self.assertEqual(['rm', '--force', CID], calls[-1])
                    else:
                        with self.assertRaisesRegex(ProtocolFailure, 'unowned_controller_container'):
                            with self.state(NEW): pass
                        self.assertFalse(any(c[0] == 'rm' for c in calls))
                self.assertEqual('label=sikkerheit.transport.owned=' + OLD, calls[0][-1])

    def test_replaced_socket_is_preserved_before_container_inspection_or_removal(self):
        with self.state() as owner, socket.socket(socket.AF_UNIX) as listener:
            owner.bind_broker(listener, self.endpoint)
        self.endpoint.unlink(); self.endpoint.write_text('unrelated')
        with patch('normalizer_state.docker') as docker:
            with self.assertRaisesRegex(ProtocolFailure, 'unowned_socket_path'):
                with self.state(NEW): pass
            docker.assert_not_called()
        self.assertEqual('unrelated', self.endpoint.read_text())

    def test_active_lock_prevents_another_transport_from_reaping_or_changing_the_journal(self):
        with self.state() as owner, socket.socket(socket.AF_UNIX) as listener:
            owner.bind_broker(listener, self.endpoint)
            content = (self.directory / 'owner.json').read_bytes()
            with patch('normalizer_state.docker') as docker:
                with self.assertRaises(BlockingIOError):
                    with self.state(NEW): pass
                docker.assert_not_called()
            self.assertEqual(content, (self.directory / 'owner.json').read_bytes())


if __name__ == '__main__': unittest.main()
