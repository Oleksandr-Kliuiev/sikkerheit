"""Bounded local execution admission. Pending grants never start a scanner or extend a job deadline."""
from dataclasses import dataclass, field
import re
import secrets
import threading
import time

from normalizer_protocol import DIGEST, IMAGE, ProtocolFailure

TOKEN = re.compile(r'[0-9a-f]{64}\Z')


@dataclass(frozen=True, repr=False)
class Grant:
    token: str
    image: str
    binding: str
    expires_at: int
    expires_monotonic: float
    slot: int


@dataclass(repr=False)
class Execution:
    grant: Grant
    owner: object
    cancelled: threading.Event = field(default_factory=threading.Event)
    cleanup_verified: bool = False


class Slots:
    def __init__(self, owners, *, utc=time.time, monotonic=time.monotonic):
        if not isinstance(owners, (list, tuple)) or not 1 <= len(owners) <= 4:
            raise ProtocolFailure('invalid_transport_capacity')
        self.owners = tuple(owners)
        self.utc, self.monotonic = utc, monotonic
        self.lock = threading.Lock()
        self.values = [None] * len(owners)
        self.quarantined = set()
        self.retired = {}

    def _expire(self):
        now = self.monotonic()
        self.retired = {binding: expiry for binding, expiry in self.retired.items() if expiry > now}
        for index, value in enumerate(self.values):
            if isinstance(value, Grant) and (value.expires_monotonic <= now or value.expires_at <= int(self.utc())):
                self.values[index] = None

    def reserve(self, image, binding):
        if not isinstance(image, str) or not IMAGE.fullmatch(image) or not isinstance(binding, str) or not DIGEST.fullmatch(binding):
            raise ProtocolFailure('invalid_transport_admission')
        with self.lock:
            self._expire()
            if binding in self.retired: raise ProtocolFailure('consumed_transport_admission')
            for value in self.values:
                grant = value.grant if isinstance(value, Execution) else value
                if grant is not None and grant.binding == binding:
                    if grant.image != image: raise ProtocolFailure('invalid_transport_admission')
                    if isinstance(value, Execution): raise ProtocolFailure('consumed_transport_admission')
                    return grant
            if len(self.retired) >= 1024: return None
            for index, value in enumerate(self.values):
                if value is None and index not in self.quarantined:
                    grant = Grant(secrets.token_hex(32), image, binding, int(self.utc()) + 10, self.monotonic() + 10, index)
                    self.values[index] = grant
                    return grant
            return None

    def acquire(self, token, image, binding):
        if not isinstance(token, str) or not TOKEN.fullmatch(token): raise ProtocolFailure('invalid_transport_grant')
        with self.lock:
            self._expire()
            for index, value in enumerate(self.values):
                if isinstance(value, Grant) and secrets.compare_digest(value.token, token):
                    if value.image != image or value.binding != binding: raise ProtocolFailure('invalid_transport_grant')
                    execution = Execution(value, self.owners[index])
                    self.values[index] = execution
                    self.retired[binding] = self.monotonic() + 90
                    return execution
            raise ProtocolFailure('invalid_transport_grant')

    def release(self, token, image, binding):
        if not isinstance(token, str) or not TOKEN.fullmatch(token): raise ProtocolFailure('invalid_transport_grant')
        with self.lock:
            self._expire()
            for index, value in enumerate(self.values):
                grant = value.grant if isinstance(value, Execution) else value
                if grant is not None and secrets.compare_digest(grant.token, token):
                    if grant.image != image or grant.binding != binding: raise ProtocolFailure('invalid_transport_grant')
                    if isinstance(value, Execution):
                        value.cancelled.set()
                        return 'cancelling'
                    self.values[index] = None
                    return 'released'
            return 'absent'

    def finish(self, execution):
        with self.lock:
            index = execution.grant.slot
            if not 0 <= index < len(self.values) or self.values[index] is not execution:
                raise ProtocolFailure('invalid_transport_slot_owner')
            self.values[index] = None
            if execution.cleanup_verified is not True: self.quarantined.add(index)

    def cancel_all(self):
        with self.lock:
            for index, value in enumerate(self.values):
                if isinstance(value, Execution): value.cancelled.set()
                else: self.values[index] = None

    def snapshot(self):
        with self.lock:
            self._expire()
            return {'capacity': len(self.values), 'pending': sum(isinstance(v, Grant) for v in self.values),
                    'running': sum(isinstance(v, Execution) for v in self.values), 'quarantined': len(self.quarantined)}
