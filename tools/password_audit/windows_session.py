"""Verify the existing Windows logon and console; never impersonate or launch as another user."""
import ctypes as c
from dataclasses import dataclass
import sys

from password_audit.windows_api import (DWORD, HANDLE, PTR, LogonData, SidAttributes,
    TokenStatistics, api, fail, sid_text, token_buffer, token_number)


@dataclass(frozen=True, repr=False)
class UserToken:
    sid: str
    session: int
    process_session: int
    logon_session: int
    logon_sid: str
    logon_kind: int
    kind: int
    elevation_type: int
    elevated: int
    integrity: str
    ui_access: int
    app_container: int
    restricted: int


def validate_token(token):
    if token.sid in ('S-1-5-18', 'S-1-5-19', 'S-1-5-20') or token.kind != 1 \
            or token.elevation_type not in (1, 3) or token.elevated != 0 \
            or token.integrity != 'S-1-16-8192' or token.ui_access != 0 or token.app_container != 0 \
            or token.restricted != 0 \
            or token.session <= 0 or token.session != token.process_session \
            or token.session != token.logon_session or token.sid != token.logon_sid \
            or token.logon_kind not in (2, 10, 11, 12):
        fail('windows_interactive_user_required')
    return token


def _token_sid(token, kind):
    buffer = token_buffer(token, kind)
    if len(buffer) < c.sizeof(SidAttributes):
        fail()
    pointer = SidAttributes.from_buffer(buffer).sid
    return sid_text(pointer, bounds=(c.addressof(buffer), len(buffer)))


def restricted_token(handle):
    # IsTokenRestricted distinguishes restricting SIDs from normal UAC filtering.
    c.set_last_error(0)
    value = api()['advapi32'].IsTokenRestricted(handle)
    if not value and c.get_last_error() != 0:
        fail()
    return int(bool(value))


def current_user():
    libraries = api()
    kernel, security = libraries['kernel32'], libraries['advapi32']
    impersonation = HANDLE()
    if security.OpenThreadToken(kernel.GetCurrentThread(), 8, True, c.byref(impersonation)):
        kernel.CloseHandle(impersonation)
        fail('windows_interactive_user_required')
    if c.get_last_error() != 1008:  # ERROR_NO_TOKEN; every other failure is unverifiable.
        fail()
    handle = HANDLE()
    if not security.OpenProcessToken(kernel.GetCurrentProcess(), 8, c.byref(handle)):
        fail()
    try:
        sid = _token_sid(handle, 1)
        session = token_number(handle, 12)
        process_session = DWORD()
        if not kernel.ProcessIdToSessionId(kernel.GetCurrentProcessId(), c.byref(process_session)):
            fail()
        buffer = token_buffer(handle, 10)
        if len(buffer) < c.sizeof(TokenStatistics):
            fail()
        statistics = TokenStatistics.from_buffer(buffer)
        pointer = PTR()
        lsa = libraries['secur32']
        if lsa.LsaGetLogonSessionData(c.byref(statistics.authentication), c.byref(pointer)) != 0 or not pointer.value:
            fail()
        try:
            if DWORD.from_address(pointer.value).value < c.sizeof(LogonData):
                fail()
            logon = LogonData.from_address(pointer.value)
            user = UserToken(sid, session, process_session.value, logon.session, sid_text(logon.sid),
                logon.kind, token_number(handle, 8), token_number(handle, 18), token_number(handle, 20),
                _token_sid(handle, 25), token_number(handle, 26), token_number(handle, 29), restricted_token(handle))
            return validate_token(user)
        finally:
            lsa.LsaFreeReturnBuffer(pointer)
    finally:
        kernel.CloseHandle(handle)


def _object_information(handle, kind):
    function = api()['user32'].GetUserObjectInformationW
    needed = DWORD()
    function(handle, kind, None, 0, c.byref(needed))
    if not 1 <= needed.value <= 4096:
        fail()
    buffer = c.create_string_buffer(needed.value)
    if not function(handle, kind, buffer, len(buffer), c.byref(needed)) or needed.value > len(buffer):
        fail()
    return buffer


def _object_name(handle):
    buffer = _object_information(handle, 2)
    if len(buffer) % 2 or not buffer.raw.endswith(b'\0\0'):
        fail()
    try:
        return buffer.raw.decode('utf-16-le').rstrip('\0')
    except UnicodeError:
        fail()


def require_windows_terminal():
    user = current_user()
    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        fail('private_terminal_required')
    libraries = api()
    kernel, desktop, wts = libraries['kernel32'], libraries['user32'], libraries['wtsapi32']
    state, size = PTR(), DWORD()
    if not wts.WTSQuerySessionInformationW(None, user.session, 8, c.byref(state), c.byref(size)):
        fail()
    try:
        if size.value != 4 or not state.value or DWORD.from_address(state.value).value != 0:
            fail('windows_active_desktop_required')
    finally:
        wts.WTSFreeMemory(state)
    station = desktop.GetProcessWindowStation()
    thread = desktop.GetThreadDesktop(kernel.GetCurrentThreadId())
    if not station or not thread or _object_name(station).casefold() != 'winsta0' \
            or _object_name(thread).casefold() != 'default':
        fail('windows_active_desktop_required')
    flags = _object_information(station, 1)
    if len(flags) != 12 or not DWORD.from_buffer_copy(flags, 8).value & 1:
        fail('windows_active_desktop_required')
    input_desktop = desktop.OpenInputDesktop(0, False, 1)  # DESKTOP_READOBJECTS; no switching.
    if not input_desktop:
        fail('windows_active_desktop_required')
    try:
        if _object_name(input_desktop).casefold() != 'default':
            fail('windows_active_desktop_required')
    finally:
        desktop.CloseDesktop(input_desktop)
    for stream, identifier in zip((sys.stdin, sys.stdout, sys.stderr), (-10, -11, -12)):
        # CRT descriptors must be the same native handles getpass/print actually use.
        import msvcrt
        handle = msvcrt.get_osfhandle(stream.fileno())
        mode = DWORD()
        if handle != kernel.GetStdHandle(identifier & 0xffffffff) or not kernel.GetConsoleMode(handle, c.byref(mode)):
            fail('private_terminal_required')
