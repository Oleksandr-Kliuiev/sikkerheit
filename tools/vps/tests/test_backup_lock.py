import fcntl
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backup_lock import maintenance_lock, main


class BackupLockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sikkerheit-backup-lock-')
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / '.maintenance.lock'

    def test_free_lock_and_private_permissions(self):
        with maintenance_lock(self.path):
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
            with self.path.open('a') as watcher:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(watcher, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with maintenance_lock(self.path, timeout=0):
            pass

    def test_waits_for_concurrent_watch_then_acquires_once(self):
        ready = threading.Event()
        def watch():
            with self.path.open('a') as watcher:
                fcntl.flock(watcher, fcntl.LOCK_EX)
                ready.set()
                time.sleep(0.08)
        worker = threading.Thread(target=watch)
        worker.start()
        self.assertTrue(ready.wait(2))
        try:
            with maintenance_lock(self.path, timeout=2, interval=0.01):
                worker.join(2)
                self.assertFalse(worker.is_alive())
        finally:
            worker.join(2)

    def test_timeout_never_enters_backup_body_or_releases_foreign_lock(self):
        with self.path.open('a') as owner:
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            entered = False
            with self.assertRaisesRegex(ValueError, 'backup_maintenance_lock_timeout'):
                with maintenance_lock(self.path, timeout=0.02, interval=0.01):
                    entered = True
            self.assertFalse(entered)
            with self.path.open('a') as other:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_exception_releases_only_own_lock(self):
        with self.assertRaisesRegex(RuntimeError, 'synthetic'):
            with maintenance_lock(self.path):
                raise RuntimeError('synthetic')
        with maintenance_lock(self.path, timeout=0):
            pass

    def test_symlink_and_unbounded_wait_refused(self):
        target = Path(self.temp.name) / 'foreign'
        target.write_text('unchanged')
        self.path.symlink_to(target)
        with self.assertRaises(OSError):
            with maintenance_lock(self.path):
                pass
        self.assertEqual(target.read_text(), 'unchanged')
        with self.assertRaises(ValueError):
            with maintenance_lock(target, timeout=601):
                pass

    def test_entrypoint_refuses_non_backup_operation(self):
        for operation in ['restore', 'expire', 'init-repository', 'check']:
            with self.subTest(operation=operation), patch.object(sys, 'argv', ['backup_lock.py', operation]):
                with self.assertRaisesRegex(ValueError, 'backup_operation_only'):
                    main()

    def test_entrypoint_reuses_original_implementation(self):
        import backup
        original = backup.Operations
        try:
            with patch.object(sys, 'argv', ['backup_lock.py', '--root', '/unused', '--project',
                                           'sikkerheit-unit', 'backup']), patch.object(backup, 'main') as invoke:
                main()
                invoke.assert_called_once_with()
                self.assertTrue(issubclass(backup.Operations, original))
                ops = object.__new__(backup.Operations)
                ops.root = Path(self.temp.name)
                with ops.lock():
                    self.assertTrue(self.path.exists())
        finally:
            backup.Operations = original


if __name__ == '__main__':
    unittest.main()
