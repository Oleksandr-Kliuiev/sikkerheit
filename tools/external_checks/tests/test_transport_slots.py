from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from normalizer_protocol import ProtocolFailure
from transport_slots import Slots

IMAGE = 'sha256:' + 'a' * 64


class Clock:
    now = 1000.0
    monotonic = 10.0


class TransportSlotTests(unittest.TestCase):
    def slots(self):
        clock = Clock()
        return Slots([object(), object()], utc=lambda: clock.now, monotonic=lambda: clock.monotonic), clock

    def test_two_slots_admit_concurrently_and_busy_has_no_execution_or_owner_effect(self):
        slots, _ = self.slots()
        with ThreadPoolExecutor(max_workers=8) as pool:
            values = list(pool.map(lambda i: slots.reserve(IMAGE, f'{i:064x}'), range(8)))
        self.assertEqual(2, sum(v is not None for v in values))
        self.assertEqual({'capacity': 2, 'pending': 2, 'running': 0, 'quarantined': 0}, slots.snapshot())

    def test_replay_keeps_original_token_and_expiry_and_does_not_steal_another_slot(self):
        slots, clock = self.slots()
        grant = slots.reserve(IMAGE, 'b' * 64)
        clock.now += 5; clock.monotonic += 5
        repeated = slots.reserve(IMAGE, 'b' * 64)
        self.assertIs(grant, repeated)
        self.assertEqual(1010, repeated.expires_at)
        self.assertEqual(1, slots.snapshot()['pending'])
        execution = slots.acquire(grant.token, IMAGE, grant.binding)
        with self.assertRaises(ProtocolFailure): slots.reserve(IMAGE, grant.binding)
        with self.assertRaises(ProtocolFailure): slots.acquire(grant.token, IMAGE, grant.binding)
        execution.cleanup_verified = True; slots.finish(execution)
        with self.assertRaises(ProtocolFailure): slots.reserve(IMAGE, grant.binding)

    def test_pending_grant_expires_by_monotonic_time_even_if_the_wall_clock_moves_back(self):
        slots, clock = self.slots(); grant = slots.reserve(IMAGE, 'b' * 64)
        clock.monotonic += 11; clock.now -= 100
        with self.assertRaises(ProtocolFailure): slots.acquire(grant.token, IMAGE, grant.binding)
        self.assertEqual(0, slots.snapshot()['pending'])

    def test_foreign_binding_or_image_never_consumes_or_cancels_another_grant(self):
        slots, _ = self.slots(); grant = slots.reserve(IMAGE, 'b' * 64)
        for image, binding in ((IMAGE, 'c' * 64), ('sha256:' + 'c' * 64, grant.binding)):
            with self.assertRaises(ProtocolFailure): slots.acquire(grant.token, image, binding)
            with self.assertRaises(ProtocolFailure): slots.release(grant.token, image, binding)
        self.assertEqual(1, slots.snapshot()['pending'])

    def test_release_cancels_a_running_slot_but_never_reissues_it_until_cleanup_is_confirmed(self):
        slots, _ = self.slots(); grant = slots.reserve(IMAGE, 'b' * 64)
        execution = slots.acquire(grant.token, IMAGE, grant.binding)
        self.assertEqual('cancelling', slots.release(grant.token, IMAGE, grant.binding))
        self.assertTrue(execution.cancelled.is_set()); self.assertEqual(1, slots.snapshot()['running'])
        slots.reserve(IMAGE, 'c' * 64)
        self.assertIsNone(slots.reserve(IMAGE, 'd' * 64))
        execution.cleanup_verified = True; slots.finish(execution)
        self.assertIsNotNone(slots.reserve(IMAGE, 'd' * 64))

    def test_unconfirmed_cleanup_quarantines_only_its_slot_and_shutdown_cancels_owned_work(self):
        slots, _ = self.slots(); first = slots.reserve(IMAGE, 'b' * 64)
        execution = slots.acquire(first.token, IMAGE, first.binding); slots.finish(execution)
        self.assertEqual(1, slots.snapshot()['quarantined'])
        next_grant = slots.reserve(IMAGE, 'c' * 64); next_execution = slots.acquire(next_grant.token, IMAGE, next_grant.binding)
        slots.cancel_all(); self.assertTrue(next_execution.cancelled.is_set())
        self.assertIsNone(slots.reserve(IMAGE, 'd' * 64))


if __name__ == '__main__': unittest.main()
