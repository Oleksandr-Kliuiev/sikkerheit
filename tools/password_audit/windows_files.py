"""Local NTFS files opened without reparse traversal; checks apply to the held handle."""
import ctypes as c
import ntpath
import os
import re

from password_audit.readers import AuditInputError
from password_audit.windows_acl import check_acl, private_descriptor
from password_audit.windows_api import DWORD, FileInfo, INVALID_HANDLE, SecurityAttributes, api, fail
from password_audit.windows_session import current_user

READ_CONTROL, DELETE = 0x20000, 0x10000
DIRECTORY, REPARSE = 0x10, 0x400
OPEN_REPARSE, BACKUP = 0x00200000, 0x02000000


def local_path(path):
    """Only unambiguous absolute DOS paths; no UNC, device, ADS, aliases or traversal."""
    value = os.fspath(path)
    if not isinstance(value, str) or len(value) > 240 or not re.match(r'^[A-Za-z]:[\\/]', value):
        fail('windows_local_ntfs_required')
    value = value.replace('/', '\\')
    parts = value[3:].split('\\')
    for part in parts:
        if not part or part in ('.', '..') or part[-1] in (' ', '.') \
                or any(ord(char) < 32 or char in '<>:"|?*' for char in part) \
                or re.fullmatch(r'(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?', part, re.I):
            fail('windows_local_ntfs_required')
    return value


def _info(handle, *, directory=False):
    kernel = api()['kernel32']
    info = FileInfo()
    if kernel.GetFileType(handle) != 1 or not kernel.GetFileInformationByHandle(handle, c.byref(info)):
        fail()
    if bool(info.attributes & DIRECTORY) != directory or info.attributes & (REPARSE | 0x1000) \
            or not directory and info.links != 1:
        fail('unsafe_windows_file')
    return info


def _same_path(handle, expected):
    buffer = c.create_unicode_buffer(32768)
    count = api()['kernel32'].GetFinalPathNameByHandleW(handle, buffer, len(buffer), 0)
    if not 0 < count < len(buffer) or buffer.value.casefold() != ('\\\\?\\' + expected).casefold():
        fail('unsafe_windows_file')


def _local_ntfs(handle, path):
    kernel = api()['kernel32']
    flags, serial, maximum = DWORD(), DWORD(), DWORD()
    filesystem = c.create_unicode_buffer(32)
    if kernel.GetDriveTypeW(path[:3]) != 3 \
            or not kernel.GetVolumeInformationByHandleW(handle, None, 0, c.byref(serial), c.byref(maximum),
                c.byref(flags), filesystem, len(filesystem)) \
            or filesystem.value != 'NTFS' or not flags.value & 8:  # FILE_PERSISTENT_ACLS
        fail('windows_local_ntfs_required')


def _open(path, access, share, creation=3, attributes=None):
    handle = api()['kernel32'].CreateFileW(path, access, share, attributes, creation, OPEN_REPARSE | BACKUP, None)
    if handle in (None, INVALID_HANDLE):
        error = c.get_last_error()
        if creation == 1 and error in (80, 183):
            raise FileExistsError('output_exists')
        fail('windows_file_open_failed')
    return handle


def _close_parents(parents):
    kernel = api()['kernel32']
    complete = True
    for handle in reversed(parents):
        if not kernel.CloseHandle(handle):
            complete = False
    return complete


def _parents(path):
    """Hold every directory without FILE_SHARE_DELETE, preventing ancestor replacement."""
    parents = []
    try:
        parent = ntpath.dirname(path)
        components = [path[:3]]
        if len(parent) > 3:
            for part in parent[3:].split('\\'):
                components.append(ntpath.join(components[-1], part))
        for component in components:
            handle = _open(component, READ_CONTROL | 0x80, 3)  # Share read/write, never delete.
            parents.append(handle)
            _info(handle, directory=True)
            _same_path(handle, component)
            _local_ntfs(handle, path)
        return parents
    except BaseException:
        _close_parents(parents)
        raise


class NativeFile:
    def __init__(self, handle, parents, user, path):
        self.handle, self.parents, self.user, self.path = handle, parents, user, path

    def check(self):
        info = _info(self.handle)
        _same_path(self.handle, self.path)
        _local_ntfs(self.handle, self.path)
        check_acl(self.handle, self.user.sid)
        return info.volume, (info.index_high << 32) | info.index_low

    def close(self):
        complete = True
        if self.handle is not None:
            complete = bool(api()['kernel32'].CloseHandle(self.handle))
            self.handle = None
        parents_closed = _close_parents(self.parents)
        self.parents = []
        return complete and parents_closed

    def rollback(self):
        if self.handle is None:
            return False
        # Delete by original handle before closing; never unlink an attacker-controlled path.
        disposition = c.c_ubyte(1)  # FILE_DISPOSITION_INFO.DeleteFile is BOOLEAN, not BOOL.
        result = bool(api()['kernel32'].SetFileInformationByHandle(self.handle, 4,
            c.byref(disposition), c.sizeof(disposition)))
        closed = self.close()
        return result and closed

    def read(self, limit):
        pieces, total = [], 0
        while total <= limit:
            buffer = c.create_string_buffer(min(65536, limit + 1 - total))
            count = DWORD()
            if not api()['kernel32'].ReadFile(self.handle, buffer, len(buffer), c.byref(count), None):
                fail('input_unreadable')
            if count.value > len(buffer):
                fail()
            if not count.value:
                return b''.join(pieces)
            pieces.append(buffer.raw[:count.value])
            total += count.value
        fail('input_size_limit')

    def write(self, data):
        for offset in range(0, len(data), 65536):
            chunk = data[offset:offset + 65536]
            buffer = c.create_string_buffer(chunk)
            count = DWORD()
            if not api()['kernel32'].WriteFile(self.handle, buffer, len(chunk), c.byref(count), None) \
                    or count.value != len(chunk):
                fail('windows_output_write_failed')
        if not api()['kernel32'].FlushFileBuffers(self.handle):
            fail('windows_output_write_failed')


def open_private(path, *, output=False):
    user = current_user()
    path = local_path(path)
    parents = _parents(path)
    native = None
    try:
        if output:
            check_acl(parents[-1], user.sid, directory=True)
            descriptor = private_descriptor(user.sid)
            try:
                attributes = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor.value, False)
                handle = _open(path, 0x40000000 | READ_CONTROL | DELETE | 0x80, 0, 1, c.byref(attributes))
            finally:
                api()['kernel32'].LocalFree(descriptor)
        else:
            handle = _open(path, 0x80000000 | READ_CONTROL, 1)  # Deny concurrent writes/deletion.
        native = NativeFile(handle, parents, user, path)
        native.check()
        return native
    except BaseException:
        if native is not None:
            if output and not native.rollback():
                fail('output_cleanup_incomplete')
            native.close()
        else:
            _close_parents(parents)
        raise


def read_private_text(path, limit, *, seen=None):
    native = open_private(path)
    try:
        identity = native.check()
        if seen is not None:
            if identity in seen:
                fail('duplicate_export_file')
            seen.add(identity)
        raw = native.read(limit)
        native.check()
        try:
            return raw.decode('utf-8-sig')
        except UnicodeError:
            fail('input_unreadable')
    finally:
        if not native.close():
            fail()
