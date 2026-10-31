"""Private per-job transport ownership. Recovery stops an old container before publishing a new capability.

This records resource ownership, not scan authorization or budgets. A managed caller must still fence
the persistent job lease and retain its original deadline and charged connection/byte reservations.
"""
import os
from pathlib import Path
import stat
import threading

from normalizer_protocol import ProtocolFailure
from normalizer_state import ControllerState


class TransportState(ControllerState):
    schema = 'sikkerheit-transport-owner-v1'
    label_key = 'sikkerheit.transport.owned'

    def __init__(self, directory, endpoint, instance, image):
        super().__init__(directory, endpoint, instance, [image])
        self.execution_lock = threading.Lock()

    def bind_broker(self, listener, path):
        if self.fd is None or self.current is None or Path(path).absolute() != self.endpoint:
            raise ProtocolFailure('transport_owner_not_bound')
        return self.bind(listener)

    def acquire_execution(self, image, endpoint):
        if self.fd is None or self.current is None or image not in self.images \
                or Path(endpoint).absolute() != self.endpoint or not self.current['socket']:
            raise ProtocolFailure('transport_owner_not_bound')
        info = self.endpoint.lstat(); identity = self.current['socket']
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() \
                or (info.st_dev, info.st_ino) != (identity['device'], identity['inode']):
            raise ProtocolFailure('transport_socket_changed')
        if not self.execution_lock.acquire(blocking=False):
            raise ProtocolFailure('transport_execution_active')
        return self.label_key + '=' + self.instance

    def release_execution(self):
        self.execution_lock.release()
