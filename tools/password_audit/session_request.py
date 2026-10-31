"""Unsigned, non-secret portal handoff. A request never authorizes export access."""
from pathlib import Path
import os
import stat
import sys
from uuid import UUID

from password_audit.batch import UUID_PATTERN
from password_audit.readers import AuditInputError
from password_audit.runtime_manifest import RuntimeInputError, strict_json

REQUEST_SCHEMA = 'password-audit-session-request-v1'
REQUEST_MAX_BYTES = 4096
REQUEST_FIELDS = {'schemaVersion', 'requestId', 'organizationId', 'language', 'minimumLength'}


def request_document(raw):
    """Reject ambiguous metadata rather than accepting credentials or executable options."""
    try:
        if not isinstance(raw, bytes) or not 1 <= len(raw) <= REQUEST_MAX_BYTES:
            raise ValueError()
        value = strict_json(raw)
        if not isinstance(value, dict) or set(value) != REQUEST_FIELDS or value['schemaVersion'] != REQUEST_SCHEMA:
            raise ValueError()
        for key in ('requestId', 'organizationId'):
            candidate = value[key]
            if not isinstance(candidate, str) or not UUID_PATTERN.fullmatch(candidate) or str(UUID(candidate)) != candidate:
                raise ValueError()
        if not isinstance(value['language'], str) or value['language'] not in ('nb', 'nn', 'en') \
                or type(value['minimumLength']) is not int or not 8 <= value['minimumLength'] <= 128:
            raise ValueError()
        return value
    except (RuntimeInputError, ValueError, TypeError, KeyError):
        raise AuditInputError('invalid_session_request') from None


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _ordinary_regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not getattr(info, 'st_file_attributes', 0) & 0x1400 \
        and 1 <= info.st_size <= REQUEST_MAX_BYTES


def _posix_request_bytes(path):
    before = path.lstat()
    if not _ordinary_regular(before) or not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_NONBLOCK'):
        raise ValueError()
    # A concurrent regular-file -> FIFO replacement must not block before fstat.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if not _ordinary_regular(opened) or _fingerprint(opened) != _fingerprint(before):
            raise ValueError()
        raw = os.read(descriptor, REQUEST_MAX_BYTES + 1)
        after = path.lstat()
        if not _ordinary_regular(after) or _fingerprint(os.fstat(descriptor)) != _fingerprint(before) \
                or _fingerprint(after) != _fingerprint(before):
            raise ValueError()
        return raw
    finally:
        os.close(descriptor)


def _windows_request_bytes(path):
    # Reuse native no-reparse opens, held parents and disk/type/path checks, while
    # deliberately omitting secret-file ACL checks for public Downloads metadata.
    from password_audit.windows_files import NativeFile, _parents, _open, _info, _same_path, _local_ntfs, local_path
    value = local_path(path)
    native = NativeFile(None, _parents(value), None, value)
    try:
        native.handle = _open(value, 0x80000000, 1)  # GENERIC_READ; deny write/delete sharing.
        before = _info(native.handle)
        _same_path(native.handle, value)
        _local_ntfs(native.handle, value)
        size = (before.size_high << 32) | before.size_low
        if not 1 <= size <= REQUEST_MAX_BYTES:
            raise ValueError()
        raw = native.read(REQUEST_MAX_BYTES)
        after = _info(native.handle)
        _same_path(native.handle, value)
        # Reading may update LastAccessTime. Creation/LastWriteTime still detect
        # relevant changes without rejecting our own bounded metadata read.
        identity = lambda info: (info.volume, info.index_high, info.index_low, info.size_high, info.size_low,
            tuple(info.times[:2]) + tuple(info.times[4:]))
        if identity(before) != identity(after):
            raise ValueError()
        return raw
    finally:
        if not native.close():
            raise ValueError()


def load_session_request(path):
    """Ordinary Downloads permissions are allowed: this file contains public metadata only.

    The bounded regular-file reader refuses linked/reparse files and changing files.
    Ordinary parent aliases are allowed for this public metadata (for example /var
    on macOS); this does not weaken the separate secret-file readers.
    Secret CSV/scope/output permissions are independently enforced by their existing readers.
    """
    try:
        path = Path(path)
        if not path.is_absolute():
            raise ValueError()
        if os.name == 'posix':
            raw = _posix_request_bytes(path)
        elif os.name == 'nt' and sys.platform == 'win32':
            raw = _windows_request_bytes(path)
        else:
            raise ValueError()
        return request_document(raw)
    except (RuntimeInputError, OSError, ValueError, TypeError):
        raise AuditInputError('invalid_session_request') from None
