"""Exclusive owner-only JSON outputs, with rollback of files created by this operation."""
import json
import os
from pathlib import Path
import stat

from password_audit.privacy import no_extended_acl
from password_audit.readers import AuditInputError


def _private_descriptor(descriptor):
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() \
            or stat.S_IMODE(info.st_mode) & 0o077 or not info.st_mode & stat.S_IRUSR:
        raise AuditInputError('unsafe_output_file')
    no_extended_acl(descriptor)
    return info


def _private_directory(descriptor):
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.getuid()) or stat.S_IMODE(info.st_mode) & 0o022:
        raise AuditInputError('unsafe_output_directory')
    no_extended_acl(descriptor)
    return info


class PrivateOutputs:
    """Reserve all destinations before processing secrets. Existing files are never changed."""
    def __init__(self, destinations):
        self.paths = {key: Path(path) for key, path in destinations.items()}
        if not self.paths or len(set(self.paths.values())) != len(self.paths):
            raise AuditInputError('distinct_output_paths_required')
        self.files = {}
        self.raw_files = {}
        self.identities = {}
        self.directories = {}
        self.written = set()
        self.native = None

    def __enter__(self):
        if os.name == 'nt':
            from password_audit.windows_api import runtime
            from password_audit.windows_output import WindowsOutputs
            runtime()
            self.native = WindowsOutputs(self.paths)
            return self.native.__enter__()
        if os.name != 'posix':
            raise AuditInputError('platform_file_privacy_not_qualified')
        try:
            for key, path in self.paths.items():
                try:
                    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_NOFOLLOW', 0))
                except OSError:
                    raise AuditInputError('unsafe_output_directory') from None
                self.directories[key] = directory
                _private_directory(directory)
                descriptor = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600, dir_fd=directory)
                self.raw_files[key] = descriptor
                info = os.fstat(descriptor)
                self.identities[key] = (info.st_dev, info.st_ino)
                self.files[key] = os.fdopen(descriptor, 'w', encoding='utf-8')
                del self.raw_files[key]  # ownership transferred to the stream
                _private_descriptor(descriptor)
            return self
        except BaseException:
            if not self._cleanup():
                raise AuditInputError('output_cleanup_incomplete') from None
            raise

    def write(self, key, value):
        if key not in self.files or key in self.written:
            raise AuditInputError('invalid_output_operation')
        stream = self.files[key]
        _private_directory(self.directories[key])
        _private_descriptor(stream.fileno())
        json.dump(value, stream, ensure_ascii=True, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
        _private_descriptor(stream.fileno())
        self.written.add(key)

    def _cleanup(self):
        complete = True
        links = {}
        for key, descriptor in self.raw_files.items():
            try:
                links[key] = os.fstat(descriptor).st_nlink
            except OSError:
                links[key] = None
            try:
                os.close(descriptor)
            except OSError:
                complete = False
            if key not in self.identities:
                # The created entry cannot be identified safely, so do not delete by name.
                complete = False
        self.raw_files.clear()
        for key, stream in self.files.items():
            try:
                links[key] = os.fstat(stream.fileno()).st_nlink
            except (OSError, ValueError):
                links[key] = None
            try:
                stream.close()
            except OSError:
                pass
        for key, identity in self.identities.items():
            path = self.paths[key]
            try:
                info = os.stat(path.name, dir_fd=self.directories[key], follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and (info.st_dev, info.st_ino) == identity:
                    os.unlink(path.name, dir_fd=self.directories[key])
                else:
                    complete = False
            except FileNotFoundError:
                # A renamed file can still exist under another name; do not claim cleanup.
                if links.get(key) != 0:
                    complete = False
            except OSError:
                complete = False
        self._close_directories()
        return complete

    def _close_directories(self):
        for directory in self.directories.values():
            os.close(directory)
        self.directories.clear()

    def __exit__(self, error_type, _error, _traceback):
        if self.native is not None:
            return self.native.__exit__(error_type, _error, _traceback)
        if error_type is not None or self.written != set(self.files):
            if not self._cleanup():
                raise AuditInputError('output_cleanup_incomplete') from None
            if error_type is None:
                raise AuditInputError('incomplete_output_operation')
            return False
        try:
            for key, stream in self.files.items():
                _private_descriptor(stream.fileno())
                directory = _private_directory(self.directories[key])
                current = os.stat(self.paths[key].parent, follow_symlinks=False)
                entry = os.stat(self.paths[key].name, dir_fd=self.directories[key], follow_symlinks=False)
                if (directory.st_dev, directory.st_ino) != (current.st_dev, current.st_ino) or \
                        (entry.st_dev, entry.st_ino) != self.identities[key] or not stat.S_ISREG(entry.st_mode):
                    raise AuditInputError('output_directory_changed')
                stream.close()
            self._close_directories()
        except BaseException:
            if not self._cleanup():
                raise AuditInputError('output_cleanup_incomplete') from None
            raise
        return False


def write_private_json(path, value):
    with PrivateOutputs({'result': path}) as output:
        output.write('result', value)
