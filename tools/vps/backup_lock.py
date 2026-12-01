"""Bounded lock wait for the backup entrypoint; storage watch remains nonblocking."""
import argparse
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import time


@contextmanager
def maintenance_lock(path, timeout=120, interval=0.1):
    if not 0 <= timeout <= 600 or not 0 < interval <= 1:
        raise ValueError('invalid_backup_lock_wait')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as lock:
        os.fchmod(lock.fileno(), 0o600)
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError('backup_maintenance_lock_timeout') from None
                time.sleep(min(interval, remaining))
        yield


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--source', type=Path, default=Path(__file__).resolve().parent)
    options, remaining = parser.parse_known_args()
    if not remaining or remaining[-1] != 'backup':
        raise ValueError('backup_operation_only')
    source = options.source.resolve(strict=True)
    if not (source / 'backup.py').is_file():
        raise ValueError('backup_source_missing')
    sys.path.insert(0, str(source))
    import backup

    class WaitingBackup(backup.Operations):
        def lock(self):
            return maintenance_lock(self.root / '.maintenance.lock')

    # Reuse the deployed backup implementation and its exact app-ID resume behavior.
    # Only this process gets the waiting lock; watch/end/restore are unchanged.
    backup.Operations = WaitingBackup
    sys.argv = [str(source / 'backup.py'), *remaining]
    backup.main()


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError, StopIteration, KeyError) as error:
        print('VPS backup operation failed: ' + type(error).__name__
              + '; inspect private service logs.', file=sys.stderr)
        sys.exit(1)
