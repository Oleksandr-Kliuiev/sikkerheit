"""The runner owns its service socket/container journal; it never owns or removes a Host broker socket."""
import threading
import os
import stat

from normalizer_protocol import ProtocolFailure
from normalizer_state import ControllerState


class ManagedTransportState(ControllerState):
    schema = 'sikkerheit-managed-transport-owner-v1'
    label_key = 'sikkerheit.transport.managed'

    def __init__(self, *args):
        super().__init__(*args)
        self.execution_lock = threading.Lock()

    def acquire_execution(self, image, _broker):
        if self.fd is None or self.current is None or image not in self.images \
                or not self.current['socket'] or not self.execution_lock.acquire(blocking=False):
            raise ProtocolFailure('managed_transport_owner_required')
        return self.label_key + '=' + self.instance

    def release_execution(self):
        self.execution_lock.release()


class ManagedTransportServiceState(ControllerState):
    schema = 'sikkerheit-managed-transport-service-v2'
    label_key = 'sikkerheit.transport.service'


class ManagedTransportSlotState(ManagedTransportState):
    schema = 'sikkerheit-managed-transport-slot-v2'
    label_key = 'sikkerheit.transport.managed.slot'

    def __exit__(self, *args):
        try:
            if self.current is not None and self.current.get('socket') is not None:
                if self.execution_lock.locked(): raise ProtocolFailure('transport_slot_cleanup_unconfirmed')
                try: info = self.endpoint.lstat()
                except FileNotFoundError: pass
                else:
                    identity = self.current['socket']
                    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() \
                            or (info.st_dev, info.st_ino) != (identity['device'], identity['inode']):
                        raise ProtocolFailure('transport_slot_socket_changed')
                    self.endpoint.unlink()
        finally:
            super().__exit__(*args)
