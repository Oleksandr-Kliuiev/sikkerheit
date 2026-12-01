from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import InvalidTool
from profiles import container_argv, scanner_argv


class ScopeTests(unittest.TestCase):
    def test_history_ignores_repository_binary_attributes_and_includes_merge_diffs(self):
        options = next(value for value in scanner_argv('git-history') if value.startswith('--log-opts='))
        for required in ('--text', '--diff-merges=first-parent', '--all', 'HEAD', '--no-ext-diff', '--no-textconv'):
            self.assertIn(required, options)

    def test_network_capability_cannot_be_combined_with_source_or_policy_mounts(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            for mounts in ({'/cache': path, '/input': path}, {'/cache': path, '/policy': path}, {'/input': path}):
                with self.assertRaisesRegex(InvalidTool, 'mount_scope'):
                    container_argv('sha256:'+'a'*64, 'db-download', mounts, 'b'*32)
            command = container_argv('sha256:'+'a'*64, 'db-download', {'/cache': path}, 'b'*32)
            self.assertEqual('bridge', command[command.index('--network')+1])
            bindings = [arg for arg in command if arg.startswith('type=bind,')]
            self.assertEqual(1, len(bindings)); self.assertIn(',dst=/cache', bindings[0])
            self.assertTrue(all(',dst=/input' not in arg and ',dst=/policy' not in arg for arg in bindings))

    def test_source_modes_have_no_network_or_writable_host_mount_and_no_implicit_policy(self):
        scopes = {'git-history': {'/input', '/policy'}, 'worktree': {'/input', '/policy'}, 'config': {'/input'},
            'sbom': {'/input', '/cache'}, 'image': {'/input', '/cache'}}
        with tempfile.TemporaryDirectory() as temp:
            for mode, targets in scopes.items():
                command = container_argv('sha256:'+'a'*64, mode, {key: Path(temp) for key in targets}, 'b'*32)
                self.assertEqual('none', command[command.index('--network')+1])
                self.assertTrue(all(arg.endswith(',readonly') for arg in command if arg.startswith('type=bind,')))
                self.assertIn('no-new-privileges', command); self.assertIn('--read-only', command)
                self.assertIn('HTTP_PROXY=', command); self.assertIn('GIT_CONFIG_GLOBAL=/dev/null', command)
                args = scanner_argv(mode)
                if mode.startswith('git') or mode == 'worktree':
                    self.assertIn('--redact=100', args); self.assertIn('--ignore-gitleaks-allow', args)
                else: self.assertIn('--config=', args); self.assertIn('--ignorefile=', args)

    def test_unpinned_images_privileged_users_foreign_owners_and_mount_option_injection_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp); mounts = {'/input': path}
            for image, owner, uid in [('latest', 'b'*32, 65532), ('sha256:'+'a'*64, '../foreign', 65532),
                                       ('sha256:'+'a'*64, 'b'*32, 0)]:
                with self.assertRaises(InvalidTool): container_argv(image, 'config', mounts, owner, uid=uid)
            unsafe = path/'source,readonly=false'; unsafe.mkdir()
            with self.assertRaises(InvalidTool): container_argv('sha256:'+'a'*64, 'config', {'/input': unsafe}, 'b'*32)
            with self.assertRaises(InvalidTool): scanner_argv('custom-shell')


if __name__ == '__main__': unittest.main()
