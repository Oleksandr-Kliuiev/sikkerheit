"""Lazy Win32 bindings. Explicit Windows widths also make ABI models testable on POSIX."""
import ctypes as c
from functools import lru_cache
import os
import sys

from password_audit.readers import AuditInputError

DWORD, WORD, BYTE, BOOL = c.c_uint32, c.c_uint16, c.c_ubyte, c.c_int32
HANDLE, PTR = c.c_void_p, c.c_void_p
INVALID_HANDLE = c.c_void_p(-1).value


class Luid(c.Structure):
    _fields_ = [('low', DWORD), ('high', c.c_int32)]


class SidAttributes(c.Structure):
    _fields_ = [('sid', PTR), ('attributes', DWORD)]


class TokenStatistics(c.Structure):
    _fields_ = [('token', Luid), ('authentication', Luid), ('expiration', c.c_int64),
                ('kind', DWORD), ('impersonation', DWORD), ('charged', DWORD),
                ('available', DWORD), ('groups', DWORD), ('privileges', DWORD), ('modified', Luid)]


class UnicodeString(c.Structure):
    _fields_ = [('length', WORD), ('maximum', WORD), ('buffer', PTR)]


class LogonData(c.Structure):
    # Only the documented prefix through Sid is read. No names or domains are accessed.
    _fields_ = [('size', DWORD), ('id', Luid), ('user', UnicodeString), ('domain', UnicodeString),
                ('package', UnicodeString), ('kind', DWORD), ('session', DWORD), ('sid', PTR)]


class FileInfo(c.Structure):
    _fields_ = [('attributes', DWORD), ('times', DWORD * 6), ('volume', DWORD),
                ('size_high', DWORD), ('size_low', DWORD), ('links', DWORD),
                ('index_high', DWORD), ('index_low', DWORD)]


class SecurityAttributes(c.Structure):
    _fields_ = [('size', DWORD), ('descriptor', PTR), ('inherit', BOOL)]


def fail(code='windows_security_unverifiable'):
    raise AuditInputError(code)


def runtime():
    if os.name != 'nt' or sys.platform != 'win32' or c.sizeof(PTR) != 8:
        fail('platform_file_privacy_not_qualified')


@lru_cache(maxsize=1)
def api():
    runtime()
    libraries = {key: c.WinDLL(key, use_last_error=True) for key in
                 ('kernel32', 'advapi32', 'secur32', 'user32', 'wtsapi32')}
    bindings = {
        'kernel32': {
            'CloseHandle': (BOOL, [HANDLE]), 'LocalFree': (PTR, [PTR]),
            'GetCurrentProcess': (HANDLE, []), 'GetCurrentThread': (HANDLE, []),
            'GetCurrentProcessId': (DWORD, []), 'GetCurrentThreadId': (DWORD, []),
            'ProcessIdToSessionId': (BOOL, [DWORD, c.POINTER(DWORD)]),
            'GetStdHandle': (HANDLE, [DWORD]), 'GetConsoleMode': (BOOL, [HANDLE, c.POINTER(DWORD)]),
            'CreateFileW': (HANDLE, [c.c_wchar_p, DWORD, DWORD, PTR, DWORD, DWORD, HANDLE]),
            'GetFileType': (DWORD, [HANDLE]),
            'ReadFile': (BOOL, [HANDLE, PTR, DWORD, c.POINTER(DWORD), PTR]),
            'WriteFile': (BOOL, [HANDLE, PTR, DWORD, c.POINTER(DWORD), PTR]),
            'FlushFileBuffers': (BOOL, [HANDLE]),
            'GetFileInformationByHandle': (BOOL, [HANDLE, c.POINTER(FileInfo)]),
            'GetFinalPathNameByHandleW': (DWORD, [HANDLE, c.c_wchar_p, DWORD, DWORD]),
            'GetDriveTypeW': (DWORD, [c.c_wchar_p]),
            'GetVolumeInformationByHandleW': (BOOL, [HANDLE, c.c_wchar_p, DWORD, c.POINTER(DWORD),
                c.POINTER(DWORD), c.POINTER(DWORD), c.c_wchar_p, DWORD]),
            'SetFileInformationByHandle': (BOOL, [HANDLE, DWORD, PTR, DWORD]),
        },
        'advapi32': {
            'IsTokenRestricted': (BOOL, [HANDLE]),
            'OpenProcessToken': (BOOL, [HANDLE, DWORD, c.POINTER(HANDLE)]),
            'OpenThreadToken': (BOOL, [HANDLE, DWORD, BOOL, c.POINTER(HANDLE)]),
            'GetTokenInformation': (BOOL, [HANDLE, DWORD, PTR, DWORD, c.POINTER(DWORD)]),
            'IsValidSid': (BOOL, [PTR]), 'GetLengthSid': (DWORD, [PTR]),
            'ConvertSidToStringSidW': (BOOL, [PTR, c.POINTER(PTR)]),
            'GetSecurityInfo': (DWORD, [HANDLE, DWORD, DWORD, c.POINTER(PTR), PTR,
                c.POINTER(PTR), PTR, c.POINTER(PTR)]),
            'GetSecurityDescriptorDacl': (BOOL, [PTR, c.POINTER(BOOL), c.POINTER(PTR), c.POINTER(BOOL)]),
            'IsValidAcl': (BOOL, [PTR]), 'GetAclInformation': (BOOL, [PTR, PTR, DWORD, DWORD]),
            'GetAce': (BOOL, [PTR, DWORD, c.POINTER(PTR)]),
            'ConvertStringSecurityDescriptorToSecurityDescriptorW': (BOOL, [c.c_wchar_p, DWORD,
                c.POINTER(PTR), c.POINTER(DWORD)]),
        },
        'secur32': {
            'LsaGetLogonSessionData': (c.c_int32, [c.POINTER(Luid), c.POINTER(PTR)]),
            'LsaFreeReturnBuffer': (c.c_int32, [PTR]),
        },
        'user32': {
            'GetProcessWindowStation': (HANDLE, []), 'GetThreadDesktop': (HANDLE, [DWORD]),
            'GetUserObjectInformationW': (BOOL, [HANDLE, c.c_int32, PTR, DWORD, c.POINTER(DWORD)]),
            'OpenInputDesktop': (HANDLE, [DWORD, BOOL, DWORD]), 'CloseDesktop': (BOOL, [HANDLE]),
        },
        'wtsapi32': {
            'WTSQuerySessionInformationW': (BOOL, [HANDLE, DWORD, DWORD, c.POINTER(PTR), c.POINTER(DWORD)]),
            'WTSFreeMemory': (None, [PTR]),
        },
    }
    for library, functions in bindings.items():
        for name, (result, arguments) in functions.items():
            function = getattr(libraries[library], name)
            function.restype, function.argtypes = result, arguments
    return libraries


def sid_text(pointer, *, bounds=None):
    libraries = api()
    if not pointer:
        fail()
    if bounds is not None:
        start, size = bounds
        if not start <= pointer <= start + size - 8:
            fail()
        # SID length is 8 + 4 * SubAuthorityCount; inspect only inside the supplied buffer.
        length = 8 + 4 * c.c_ubyte.from_address(pointer + 1).value
        if pointer + length > start + size:
            fail()
    if not libraries['advapi32'].IsValidSid(pointer):
        fail()
    value = PTR()
    if not libraries['advapi32'].ConvertSidToStringSidW(pointer, c.byref(value)):
        fail()
    try:
        return c.wstring_at(value.value)
    finally:
        libraries['kernel32'].LocalFree(value)


def token_buffer(token, kind):
    function = api()['advapi32'].GetTokenInformation
    needed = DWORD()
    function(token, kind, None, 0, c.byref(needed))
    if not 1 <= needed.value <= 65536:
        fail()
    buffer = c.create_string_buffer(needed.value)
    if not function(token, kind, buffer, len(buffer), c.byref(needed)) or needed.value > len(buffer):
        fail()
    return buffer


def token_number(token, kind):
    buffer = token_buffer(token, kind)
    if len(buffer) != 4:
        fail()
    return DWORD.from_buffer_copy(buffer).value

