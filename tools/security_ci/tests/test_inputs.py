from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import InvalidTool
import inputs


class GitScopeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup); self.root = Path(temp.name)
        self.repo = self.root/'repo'; self.repo.mkdir()
        inputs.git(self.repo, 'init', '--initial-branch=main')
        (self.repo/'.gitignore').write_text('ignored.private\n')
        (self.repo/'app.cfg').write_text('synthetic before\n')
        inputs.git(self.repo, 'add', '.gitignore', 'app.cfg'); self.commit('Initial synthetic input')

    def commit(self, message):
        inputs.git(self.repo, '-c', 'user.name=Sikkerheit Synthetic', '-c', 'user.email=synthetic@example.invalid', 'commit', '-m', message)

    def test_dirty_tracked_and_nonignored_files_are_included_but_ignored_private_files_are_not(self):
        (self.repo/'app.cfg').write_text('synthetic changed\n'); (self.repo/'new.txt').write_text('new source\n')
        (self.repo/'ignored.private').write_text('PRIVATE-CANARY\n')
        output = self.root/'snapshot'; value = inputs.worktree(self.repo, output)
        self.assertEqual({'.gitignore', 'app.cfg', 'new.txt'}, set(value['files']))
        self.assertEqual('synthetic changed\n', (output/'repository/app.cfg').read_text())
        self.assertFalse((output/'repository/ignored.private').exists())
        self.assertEqual('synthetic changed\n', (self.repo/'app.cfg').read_text())

    def test_symlink_to_another_scope_is_never_copied(self):
        foreign = self.root/'foreign'; foreign.write_text('PRIVATE-CANARY\n')
        (self.repo/'linked.txt').symlink_to(foreign)
        output = self.root/'snapshot'
        with self.assertRaisesRegex(InvalidTool, 'symlink'): inputs.worktree(self.repo, output)
        self.assertFalse((output/'repository/linked.txt').exists())

    def test_history_keeps_a_deleted_file_and_all_reachable_refs_without_hardlinks(self):
        before = inputs.git(self.repo, 'rev-parse', 'HEAD').decode().strip()
        inputs.git(self.repo, 'tag', 'synthetic-before-delete')
        (self.repo/'app.cfg').unlink(); inputs.git(self.repo, 'add', 'app.cfg'); self.commit('Remove synthetic file')
        output = self.root/'history'; value = inputs.history(self.repo, output)
        self.assertEqual(2, len(value['commits'])); self.assertIn(before, value['commits'])
        self.assertEqual(b'synthetic before\n', inputs.git(output/'repository', 'show', before+':app.cfg'))
        self.assertFalse((self.repo/'app.cfg').exists())

    def test_shallow_history_and_nested_root_are_refused_before_reading_a_wider_scope(self):
        nested = self.repo/'child'; nested.mkdir()
        with self.assertRaisesRegex(InvalidTool, 'exact_repository_root'): inputs.worktree(nested, self.root/'nested-snapshot')
        head = inputs.git(self.repo, 'rev-parse', 'HEAD')
        (self.repo/'.git/shallow').write_bytes(head)
        with self.assertRaisesRegex(InvalidTool, 'shallow'): inputs.history(self.repo, self.root/'history')

    def test_detached_checkout_commit_is_included_even_when_no_ref_points_to_it(self):
        inputs.git(self.repo, 'checkout', '--detach')
        (self.repo/'app.cfg').write_text('synthetic detached\n'); inputs.git(self.repo, 'add', 'app.cfg'); self.commit('Detached synthetic input')
        detached = inputs.git(self.repo, 'rev-parse', 'HEAD').decode().strip()
        value = inputs.history(self.repo, self.root/'history')
        self.assertIn(detached, value['commits']); self.assertEqual(detached, value['head'])


if __name__ == '__main__': unittest.main()
