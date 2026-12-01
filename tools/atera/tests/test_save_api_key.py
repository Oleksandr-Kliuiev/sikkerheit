import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import save_api_key as save


@unittest.skipUnless(os.name == 'posix', 'owner-local Mac/Linux helper')
class SaveTokenTests(unittest.TestCase):
    def test_private_file_and_directory_and_exclusive_write(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'private/api-key'
            save.store('existing-token', path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(FileExistsError):
                save.store('replacement', path)
            self.assertEqual(path.read_text(), 'existing-token')

    def test_symlink_and_public_destination_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            public = root / 'public'
            public.mkdir(mode=0o755)
            public.chmod(0o755)
            link = root / 'link'
            link.symlink_to(public, target_is_directory=True)
            for path in [public / 'api-key', link / 'api-key']:
                with self.assertRaises(ValueError):
                    save.store('existing-token', path)
            self.assertFalse((public / 'api-key').exists())

    def test_control_characters_empty_and_oversized_tokens_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'api-key'
            for value in ['', 'token\nsecret', 'token secret', 'x' * 8193]:
                with self.assertRaises(ValueError):
                    save.store(value, path)
            self.assertFalse(path.exists())

    def test_non_interactive_input_never_prompts_or_saves(self):
        with patch.object(sys, 'argv', ['save']), patch.object(sys.stdin, 'isatty', return_value=False), \
                patch.object(save.getpass, 'getpass') as prompt, patch.object(save, 'store') as store, \
                patch('sys.stderr', new_callable=io.StringIO):
            self.assertEqual(save.main(), 1)
        prompt.assert_not_called()
        store.assert_not_called()


if __name__ == '__main__':
    unittest.main()
