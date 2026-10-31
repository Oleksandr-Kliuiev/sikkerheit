"""Native artifact extraction and private material guards without privileged operations or Docker."""
import hashlib
import io
from pathlib import Path
import os
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import native_host_lab as native


class NativePackagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.patcher = patch.object(native, 'BINARIES', self.root / 'installed')
        self.patcher.start(); self.addCleanup(self.patcher.stop)

    def archive(self, name='NativeHostProbe', data=b'not executable synthetic binary'):
        target = self.root / 'native.tar.gz'
        with tarfile.open(target, 'w:gz') as archive:
            item = tarfile.TarInfo(name); item.size = len(data); item.mode = 0o755
            archive.addfile(item, io.BytesIO(data))
        return target, hashlib.sha256(target.read_bytes()).hexdigest()

    def test_expected_digest_precedes_any_extraction(self):
        bundle, _ = self.archive()
        with self.assertRaisesRegex(ValueError, 'bundle_digest_mismatch'):
            native.unpack(bundle, 'b' * 64)
        self.assertFalse(native.BINARIES.exists())

    def test_bundle_can_be_reused_only_if_every_installed_file_is_identical(self):
        bundle, digest = self.archive()
        executable = native.unpack(bundle, digest)
        self.assertEqual(executable, native.unpack(bundle, digest))
        executable.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'native_binary_changed'):
            native.unpack(bundle, digest)

    def test_unexpected_file_and_symlink_substitution_are_rejected(self):
        bundle, digest = self.archive()
        executable = native.unpack(bundle, digest)
        extra = executable.parent / 'unexpected.dll'; extra.write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'native_binary_changed'):
            native.unpack(bundle, digest)
        extra.unlink(); executable.unlink(); executable.symlink_to(bundle)
        with self.assertRaisesRegex(ValueError, 'native_binary_changed'):
            native.unpack(bundle, digest)

    def test_archive_cannot_escape_installation_root(self):
        bundle, digest = self.archive('../../../outside', b'must not be written')
        with self.assertRaises(tarfile.FilterError):
            native.unpack(bundle, digest)
        self.assertFalse((self.root / 'outside').exists())

    def test_existing_directory_without_owned_manifest_is_not_reused(self):
        bundle, digest = self.archive()
        (native.BINARIES / digest).mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, 'existing_native_bundle_not_owned'):
            native.unpack(bundle, digest)

    def test_private_file_never_overwrites_existing_material_or_follows_symlink(self):
        target = self.root / 'key'
        native.private(target, b'synthetic', os.getuid(), os.getgid())
        self.assertEqual(0o600, target.stat().st_mode & 0o777)
        with self.assertRaises(FileExistsError):
            native.private(target, b'changed', os.getuid(), os.getgid())
        alias = self.root / 'alias'; alias.symlink_to(target)
        with self.assertRaises(OSError):
            native.private(alias, b'changed', os.getuid(), os.getgid())
        self.assertEqual(b'synthetic', target.read_bytes())


if __name__ == '__main__':
    unittest.main()
