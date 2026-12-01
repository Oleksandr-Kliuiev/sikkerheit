"""A non-elevated Linux process in its own user's foreground controlling terminal."""
import ctypes
import os
from pathlib import Path
import stat

from password_audit.readers import AuditInputError


def _process_status():
    # Kernel metadata only; no home-directory, environment, browser or logind discovery.
    try:
        with Path('/proc/self/status').open('r', encoding='ascii') as stream:
            text = stream.read(16385)
        if len(text) > 16384:
            raise AuditInputError('linux_session_unverifiable')
        keys = ('Uid', 'Gid', 'CapInh', 'CapPrm', 'CapEff', 'CapAmb')
        rows = {}
        for line in text.splitlines():
            key, separator, value = line.partition(':')
            if key in keys:
                if not separator or key in rows:
                    raise AuditInputError('linux_session_unverifiable')
                rows[key] = value.split()
        if set(rows) != set(keys):
            raise AuditInputError('linux_session_unverifiable')
        uid = tuple(int(value, 10) for value in rows['Uid'])
        gid = tuple(int(value, 10) for value in rows['Gid'])
        if len(uid) != 4 or len(gid) != 4 or any(value < 0 for value in (*uid, *gid)):
            raise AuditInputError('linux_session_unverifiable')
        capabilities = []
        for key in keys[2:]:
            values = rows[key]
            if len(values) != 1 or not 1 <= len(values[0]) <= 16 \
                    or any(char not in '0123456789abcdefABCDEF' for char in values[0]):
                raise AuditInputError('linux_session_unverifiable')
            capabilities.append(int(values[0], 16))
        return uid, gid, capabilities
    except AuditInputError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError):
        raise AuditInputError('linux_session_unverifiable') from None


def _terminal_session(descriptor):
    try:
        library = ctypes.CDLL(None, use_errno=True)
        function = library.tcgetsid
        function.argtypes = [ctypes.c_int]
        function.restype = ctypes.c_int
        session_id = function(descriptor)
        if session_id < 0:
            raise AuditInputError('linux_user_session_required')
        return session_id
    except AuditInputError:
        raise
    except (OSError, AttributeError, TypeError, ValueError):
        raise AuditInputError('linux_session_unverifiable') from None


def require_linux_user_session():
    try:
        uid, gid = os.getuid(), os.getgid()
        if uid <= 0 or gid <= 0 or os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid):
            raise AuditInputError('interactive_user_required')
        status_uid, status_gid, capabilities = _process_status()
        if status_uid != (uid,) * 4 or status_gid != (gid,) * 4 or any(capabilities):
            raise AuditInputError('interactive_user_required')
        session_id, process_group = os.getsid(0), os.getpgrp()
        if session_id <= 0 or process_group <= 0:
            raise AuditInputError('linux_session_unverifiable')
        terminals = []
        for descriptor in (0, 1, 2):
            if not os.isatty(descriptor):
                raise AuditInputError('private_terminal_required')
            info = os.fstat(descriptor)
            if not stat.S_ISCHR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o047:
                raise AuditInputError('linux_user_session_required')
            if _terminal_session(descriptor) != session_id or os.tcgetpgrp(descriptor) != process_group:
                raise AuditInputError('linux_user_session_required')
            terminals.append((info.st_dev, info.st_ino, info.st_rdev))
        if len(set(terminals)) != 1:
            raise AuditInputError('linux_user_session_required')
    except AuditInputError:
        raise
    except (OSError, AttributeError, TypeError, ValueError):
        raise AuditInputError('linux_session_unverifiable') from None
