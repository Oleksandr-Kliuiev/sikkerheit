import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from neighbors import compare


def row(identity='original', test=False, image='image-one'):
    return dict(id=identity, image=image, restartCount=0, startedAt='fixed', testcontainers=test)


class NeighborOwnershipTests(unittest.TestCase):
    def test_same_persistent_neighbors_are_unchanged(self):
        value = compare([row()], [row()])
        self.assertTrue(value['originalNeighborsUnchanged']); self.assertTrue(value['protectedNeighborsUnchanged'])
        self.assertFalse(value['foreignConcurrentActivity'])

    def test_disappearing_persistent_container_is_never_hidden(self):
        value = compare([row()], [])
        self.assertFalse(value['protectedNeighborsUnchanged']); self.assertEqual(['original'], value['protectedNeighborChanges'])

    def test_changed_persistent_image_cannot_pass_as_test_activity(self):
        value = compare([row()], [row(image='changed')])
        self.assertFalse(value['protectedNeighborsUnchanged'])

    def test_recorded_testcontainers_disappearance_is_explicit_not_renamed_unchanged(self):
        value = compare([row(), row('root-test', test=True)], [row()])
        self.assertFalse(value['originalNeighborsUnchanged']); self.assertTrue(value['protectedNeighborsUnchanged'])
        self.assertEqual(['root-test'], value['knownTestcontainersConcurrentChange'])
        self.assertTrue(value['foreignConcurrentActivity'])

    def test_new_foreign_container_is_observed_without_claiming_mutation_of_originals(self):
        value = compare([row()], [row(), row('new-root-test', test=True)])
        self.assertTrue(value['originalNeighborsUnchanged']); self.assertTrue(value['protectedNeighborsUnchanged'])
        self.assertEqual(1, value['foreignAddedCount']); self.assertTrue(value['foreignConcurrentActivity'])


if __name__ == '__main__': unittest.main()
