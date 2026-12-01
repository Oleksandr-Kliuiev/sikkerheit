"""Exclusive native Windows JSON outputs with rollback by held handle."""
import json

from password_audit.windows_api import fail
from password_audit.windows_files import open_private


class WindowsOutputs:
    def __init__(self, paths):
        self.paths, self.files, self.written = paths, {}, set()

    def __enter__(self):
        try:
            for key, path in self.paths.items():
                self.files[key] = open_private(path, output=True)
            return self
        except BaseException:
            if not self._cleanup():
                fail('output_cleanup_incomplete')
            raise

    def write(self, key, value):
        if key not in self.files or key in self.written:
            fail('invalid_output_operation')
        native = self.files[key]
        native.check()
        # JSON contains only the existing aggregate contract; no password/SID/path fields are added.
        native.write((json.dumps(value, ensure_ascii=True, indent=2) + '\n').encode('utf-8'))
        native.check()
        self.written.add(key)

    def _cleanup(self):
        complete = True
        for native in self.files.values():
            if not native.rollback():
                complete = False
        return complete

    def __exit__(self, error_type, _error, _traceback):
        if error_type is not None or self.written != set(self.files):
            if not self._cleanup():
                fail('output_cleanup_incomplete')
            if error_type is None:
                fail('incomplete_output_operation')
            return False
        try:
            # Check all handles before closing any, so every failure can still roll back the whole batch.
            for native in self.files.values():
                native.check()
        except BaseException:
            if not self._cleanup():
                fail('output_cleanup_incomplete')
            raise
        closed = [native.close() for native in self.files.values()]
        if not all(closed):
            fail('windows_security_unverifiable')
        return False
