"""Linux 64-bit descriptor ACL checks for local POSIX ACL filesystems."""
import ctypes
import errno
import os
import sys

from password_audit.readers import AuditInputError

# Other ACL models (NFSv4, CIFS, FUSE/virtiofs, unknown filesystems) are not inferred from ENODATA.
LOCAL_FILESYSTEMS = {0xEF53: 'ext', 0x58465342: 'xfs', 0x9123683E: 'btrfs',
    0x01021994: 'tmpfs', 0x794C7630: 'overlay'}


class _StatFs(ctypes.Structure):
    _fields_ = [('f_type', ctypes.c_long), ('f_bsize', ctypes.c_long),
        ('f_blocks', ctypes.c_uint64), ('f_bfree', ctypes.c_uint64), ('f_bavail', ctypes.c_uint64),
        ('f_files', ctypes.c_uint64), ('f_ffree', ctypes.c_uint64), ('f_fsid', ctypes.c_int * 2),
        ('f_namelen', ctypes.c_long), ('f_frsize', ctypes.c_long), ('f_flags', ctypes.c_long),
        ('f_spare', ctypes.c_long * 4)]


def filesystem_kind(descriptor):
    """Use the open file's filesystem, never pathname/mount-name guessing."""
    try:
        if sys.platform != 'linux' or os.uname().machine not in ('x86_64', 'aarch64') \
                or ctypes.sizeof(ctypes.c_void_p) != 8 or ctypes.sizeof(ctypes.c_long) != 8 \
                or ctypes.sizeof(_StatFs) != 120:
            raise AuditInputError('platform_file_privacy_not_qualified')
        library = ctypes.CDLL(None, use_errno=True)
        function = library.fstatfs
        function.argtypes = [ctypes.c_int, ctypes.POINTER(_StatFs)]
        function.restype = ctypes.c_int
        info = _StatFs()
        if function(descriptor, ctypes.byref(info)) != 0:
            raise AuditInputError('input_acl_unverifiable')
        kind = LOCAL_FILESYSTEMS.get(info.f_type)
        if kind is None:
            raise AuditInputError('input_filesystem_not_qualified')
        return kind
    except AuditInputError:
        raise
    except (OSError, AttributeError, TypeError, ValueError):
        raise AuditInputError('input_acl_unverifiable') from None


def no_linux_acl(descriptor):
    kind = filesystem_kind(descriptor)
    try:
        os.getxattr(descriptor, 'system.posix_acl_access')
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise AuditInputError('input_acl_unverifiable') from None
    except (AttributeError, TypeError, ValueError):
        raise AuditInputError('input_acl_unverifiable') from None
    else:
        # An ACL is refused even if its mask currently hides all named-user/group permissions.
        raise AuditInputError('extended_input_acl_not_allowed')
    return kind
