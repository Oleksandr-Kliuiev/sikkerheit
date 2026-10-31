"""Conservative descriptor-based checks; no mutation of an input's mode or ACL."""
import ctypes
import errno
import os
import sys


def no_extended_acl(descriptor):
    """Refuse any extended ACL, including deny-only ACLs. Failure to inspect is not success."""
    from password_audit.readers import AuditInputError
    try:
        if sys.platform == 'darwin':
            library = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
            signatures = {
                'acl_get_fd_np': ([ctypes.c_int, ctypes.c_int], ctypes.c_void_p),
                'acl_free': ([ctypes.c_void_p], ctypes.c_int),
            }
            for name, (arguments, result) in signatures.items():
                function = getattr(library, name)
                function.argtypes, function.restype = arguments, result
            ctypes.set_errno(0)
            acl = library.acl_get_fd_np(descriptor, 0x100)  # ACL_TYPE_EXTENDED, sys/acl.h
            if not acl:
                # Native APFS control: no extended ACL gives ENOENT on the open descriptor.
                if ctypes.get_errno() == errno.ENOENT:
                    return
                raise AuditInputError('input_acl_unverifiable')
            try:
                raise AuditInputError('extended_input_acl_not_allowed')
            finally:
                library.acl_free(acl)
        elif sys.platform.startswith('linux'):
            from password_audit.linux_privacy import no_linux_acl
            no_linux_acl(descriptor)
        else:
            raise AuditInputError('platform_file_privacy_not_qualified')
    except AuditInputError:
        raise
    except (OSError, AttributeError, TypeError, ValueError):
        raise AuditInputError('input_acl_unverifiable') from None
