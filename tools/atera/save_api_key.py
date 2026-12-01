"""Owner-local hidden input for an existing Atera token. No network requests.

Creates a new 0600 file in a 0700 lab directory; never replaces a saved token.
This stores the token only; it does not verify its permissions or expiry.
"""
import getpass
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
DESTINATION = ROOT / '.dev/atera/api-key'


def store(key, path=DESTINATION):
    if os.name != 'posix' or not key or len(key) > 8192 or any(ord(c) < 33 or ord(c) > 126 for c in key):
        raise ValueError('invalid_token_or_platform')
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ValueError('symlink_destination')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ValueError('directory_not_private')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as output:
            output.write(key)
            output.flush()
            os.fsync(output.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise


def main():
    try:
        if len(sys.argv) != 1 or not sys.stdin.isatty() or not sys.stderr.isatty():
            raise ValueError('interactive_terminal_required')
        if DESTINATION.exists() or DESTINATION.is_symlink():
            raise FileExistsError()
        key = getpass.getpass('Existing Atera API token (hidden; local file only): ')
        store(key)
        print('Atera token saved locally (0600). No API requests have run; permissions are not verified.')
        return 0
    except Exception:
        print('Stopped. No token values are logged. Use an interactive Mac terminal; existing files are never replaced.',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
