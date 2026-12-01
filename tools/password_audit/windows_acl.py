"""Conservative NTFS owner/DACL policy; host administrators remain trusted."""
import ctypes as c
from dataclasses import dataclass

from password_audit.windows_api import BOOL, DWORD, PTR, api, fail, sid_text

TRUSTED = frozenset(('S-1-5-18', 'S-1-5-32-544'))


@dataclass(frozen=True)
class Ace:
    kind: int
    flags: int
    mask: int
    sid: str


def validate_acl(owner, user, present, aces, *, directory=False):
    if owner != user or not present or aces is None:
        fail('private_windows_acl_required')
    for ace in aces:
        # Callback, object, conditional and all unknown ACE models are closed.
        if ace.kind not in (0, 1) or ace.flags & ~0x1f:
            fail('windows_acl_not_supported')
        if ace.kind == 1 or ace.mask == 0:
            continue
        if directory and ace.flags & 0x08:
            continue  # Inherit-only cannot grant access to this parent; new files have protected DACLs.
        if ace.sid not in TRUSTED | {user}:
            fail('private_windows_acl_required')


def check_acl(handle, user, *, directory=False):
    libraries = api()
    security = libraries['advapi32']
    owner, dacl, descriptor = PTR(), PTR(), PTR()
    if security.GetSecurityInfo(handle, 1, 5, c.byref(owner), None, c.byref(dacl), None,
                                c.byref(descriptor)) != 0:
        fail()
    try:
        present, defaulted, actual = BOOL(), BOOL(), PTR()
        if not security.GetSecurityDescriptorDacl(descriptor, c.byref(present), c.byref(actual), c.byref(defaulted)):
            fail()
        if not actual.value or actual.value != dacl.value or not security.IsValidAcl(actual):
            fail('private_windows_acl_required')
        information = (DWORD * 3)()
        if not security.GetAclInformation(actual, information, c.sizeof(information), 2):
            fail()
        count, used, _free = information
        if count > 4096 or not 8 <= used <= 65535:
            fail()
        entries = []
        for index in range(count):
            pointer = PTR()
            if not security.GetAce(actual, index, c.byref(pointer)):
                fail()
            address = pointer.value or 0
            if not actual.value + 8 <= address <= actual.value + used - 8:
                fail()
            header = c.string_at(address, 8)
            size = int.from_bytes(header[2:4], 'little')
            if size < 16 or address + size > actual.value + used:
                fail()
            if header[0] not in (0, 1):
                fail('windows_acl_not_supported')
            entries.append(Ace(header[0], header[1], int.from_bytes(header[4:8], 'little'),
                               sid_text(address + 8, bounds=(address, size))))
        validate_acl(sid_text(owner.value), user, bool(present.value), entries, directory=directory)
    finally:
        libraries['kernel32'].LocalFree(descriptor)


def private_descriptor(user):
    """Caller owns LocalFree. Protection is applied atomically by CreateFile, before writing."""
    descriptor = PTR()
    sddl = f'O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)'
    if not api()['advapi32'].ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1,
            c.byref(descriptor), None):
        fail()
    return descriptor
