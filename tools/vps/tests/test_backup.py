import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from archive import PAYLOAD_DIRECTORIES, extract, manifest, private_directory, verify
from backup import Operations

CONTAINER = 'c' * 64


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sikkerheit-vps-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in (*PAYLOAD_DIRECTORIES, 'backup-credentials', 'backups'):
            private_directory(self.root / name)
        (self.root / 'backup-credentials/password').write_text('private-test-password')
        (self.root / 'backup-credentials/password').chmod(0o600)
        (self.root / 'config/appsettings.vps.json').write_text(json.dumps({'Jobs': {'Enabled': True}}))
        (self.root / 'runtime-secrets/test').write_text('sensitive-cache')
        self.ops = Operations(self.root, 'sikkerheit-vps-unit')
        self.calls = []
        runner = patch('backup.run', side_effect=self.docker)
        runner.start()
        self.addCleanup(runner.stop)

    def docker(self, command, **_):
        # Only the exact resume of the stopped app goes through run() here.
        self.assertEqual(command[:2], ['docker', 'start'])
        self.calls.append(tuple(command[1:]))
        return subprocess.CompletedProcess(command, 0, b'')

    def compose(self, *args, stdout=subprocess.PIPE):
        self.calls.append(args)
        if args[:1] == ('exec',):
            stdout.write(b'PGDMP-valid-unit-fixture')
        return subprocess.CompletedProcess(args, 0, CONTAINER.encode() if args[:1] == ('ps',) else b'')

    def restic(self, *args, stdout=subprocess.PIPE):
        self.calls.append(args)
        if args[0] == 'backup':
            stage = Path(args[-4])
            verify(stage)
            self.assertTrue((stage / 'runtime-secrets/test').exists())
            self.assertFalse((stage / 'backup-credentials').exists())
        return subprocess.CompletedProcess(args, 0, json.dumps({'message_type': 'summary', 'snapshot_id': 'a' * 64}).encode())

    def test_consistent_snapshot_includes_keys_and_resumes_the_service(self):
        with patch.object(self.ops, 'compose', side_effect=self.compose), patch.object(self.ops, 'restic', side_effect=self.restic):
            self.assertEqual(self.ops.backup(), 'a' * 64)
        verbs = [call[0] for call in self.calls]
        self.assertLess(verbs.index('stop'), verbs.index('exec'))
        self.assertLess(verbs.index('exec'), verbs.index('backup'))
        self.assertEqual(verbs[-1], 'start')
        self.assertEqual(json.loads((self.root / 'backups/status.json').read_text())['state'], 'verified')
        self.assertEqual(list(self.root.glob('.backup-staging-*')), [])

    def test_failed_dump_or_repository_check_resumes_service_and_marks_failure(self):
        for failure in ('dump', 'check'):
            with self.subTest(failure=failure):
                self.calls.clear()
                def compose(*args, stdout=subprocess.PIPE):
                    if failure == 'dump' and args[0] == 'exec':
                        raise subprocess.CalledProcessError(1, ['pg_dump'])
                    return self.compose(*args, stdout=stdout)
                def restic(*args, stdout=subprocess.PIPE):
                    if failure == 'check' and args[0] == 'check':
                        raise subprocess.CalledProcessError(1, ['restic'])
                    return self.restic(*args, stdout=stdout)
                with patch.object(self.ops, 'compose', side_effect=compose), patch.object(self.ops, 'restic', side_effect=restic):
                    with self.assertRaises(subprocess.CalledProcessError): self.ops.backup()
                self.assertEqual(self.calls[-1], ('start', CONTAINER))
                self.assertEqual(json.loads((self.root / 'backups/status.json').read_text())['state'], 'failed')

    def test_manifest_rejects_changed_missing_and_unlisted_files(self):
        (self.root / 'database.dump').write_bytes(b'PGDMP')
        manifest(self.root, {'restoreSince': '2026-10-18T12:00:00Z'})
        verify(self.root)
        path = self.root / 'runtime-secrets/test'
        path.write_text('corrupt')
        with self.assertRaises(ValueError): verify(self.root)
        path.unlink()
        with self.assertRaises(ValueError): verify(self.root)

    def test_tar_traversal_and_links_cannot_escape_a_new_private_target(self):
        for name, kind in (('../escape', tarfile.REGTYPE), ('/absolute', tarfile.REGTYPE),
                           ('linked', tarfile.SYMTYPE), ('hardlinked', tarfile.LNKTYPE)):
            with self.subTest(name=name):
                archive = self.root / 'bad.tar'
                with tarfile.open(archive, 'w') as target:
                    info = tarfile.TarInfo(name)
                    info.type = kind
                    info.linkname = '/etc/passwd'
                    target.addfile(info, io.BytesIO(b''))
                with self.assertRaises(ValueError): extract(archive, self.root / ('restore-' + str(len(list(self.root.iterdir())))))

    def test_restore_never_overwrites_existing_target_or_uses_implicit_latest(self):
        with self.assertRaises(ValueError): self.ops.restore('latest', self.root / 'new')
        with self.assertRaises(ValueError): self.ops.restore('a' * 64, self.root)

    def test_symlinks_in_payload_are_refused(self):
        (self.root / 'files/link').symlink_to(self.root / 'runtime-secrets/test')
        (self.root / 'database.dump').write_bytes(b'PGDMP')
        with self.assertRaises(ValueError): manifest(self.root, {})


if __name__ == '__main__': unittest.main()
