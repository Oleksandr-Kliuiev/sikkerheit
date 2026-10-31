"""Adversarial Win32 policy/handle models. These are not native Windows qualification."""
import ctypes as c
from dataclasses import replace
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.readers import AuditInputError, private_text
from password_audit.windows_acl import Ace, check_acl, validate_acl
from password_audit.windows_api import FileInfo, LogonData, SecurityAttributes, SidAttributes, TokenStatistics, runtime
from password_audit.windows_files import NativeFile, _info, _local_ntfs, _parents, local_path, open_private, read_private_text
from password_audit.windows_output import WindowsOutputs
from password_audit.windows_session import UserToken, current_user, restricted_token, require_windows_terminal, validate_token

SID = 'S-1-5-21-101-202-303-1001'
USER = UserToken(SID, 3, 3, 3, SID, 2, 1, 3, 0, 'S-1-16-8192', 0, 0, 0)


class WindowsPolicyTests(unittest.TestCase):
    def test_restricted_token_api_error_cannot_be_treated_as_unrestricted(self):
        security = MagicMock()
        with patch('password_audit.windows_session.api', return_value={'advapi32': security}), \
                patch('password_audit.windows_session.c.set_last_error', create=True), \
                patch('password_audit.windows_session.c.get_last_error', create=True, return_value=5):
            security.IsTokenRestricted.return_value = 0
            with self.assertRaises(AuditInputError): restricted_token(1)
            security.IsTokenRestricted.return_value = 1
            self.assertEqual(1, restricted_token(1))
        with patch('password_audit.windows_session.api', return_value={'advapi32': security}), \
                patch('password_audit.windows_session.c.set_last_error', create=True), \
                patch('password_audit.windows_session.c.get_last_error', create=True, return_value=0):
            security.IsTokenRestricted.return_value = 0
            self.assertEqual(0, restricted_token(1))

    def test_win64_abi_does_not_depend_on_host_c_long_width(self):
        self.assertEqual((52, 56, 80, 16, 24), tuple(c.sizeof(kind) for kind in
            (FileInfo, TokenStatistics, LogonData, SidAttributes, SecurityAttributes)))
        self.assertEqual((64, 68, 72), tuple(getattr(LogonData, field).offset for field in ('kind', 'session', 'sid')))

    def test_null_foreign_owner_and_broad_grants_are_rejected(self):
        safe = [Ace(0, 0, 0x1f01ff, sid) for sid in (SID, 'S-1-5-18', 'S-1-5-32-544')]
        validate_acl(SID, SID, True, safe)
        for owner, present, aces in [('S-1-5-18', True, safe), (SID, False, safe), (SID, True, None)]:
            with self.assertRaisesRegex(AuditInputError, 'private_windows_acl_required'):
                validate_acl(owner, SID, present, aces)
        for sid in ('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-21-101-202-303-9999'):
            # Even WRITE_DAC/DELETE alone can expose or replace data; read-only checks are insufficient.
            for mask in (1, 0x40000, 0x10000, 0x10000000):
                with self.assertRaisesRegex(AuditInputError, 'private_windows_acl_required'):
                    validate_acl(SID, SID, True, safe + [Ace(0, 0x10, mask, sid)])

    def test_deny_is_not_a_grant_unknown_aces_closed_and_parent_inherit_only_is_distinct(self):
        validate_acl(SID, SID, True, [Ace(1, 0, 1, 'S-1-1-0')])
        inherited_only = [Ace(0, 0x0b, 0x10000000, 'S-1-3-0')]
        validate_acl(SID, SID, True, inherited_only, directory=True)
        with self.assertRaisesRegex(AuditInputError, 'private_windows_acl_required'):
            validate_acl(SID, SID, True, inherited_only)
        for kind, flags in [(5, 0), (9, 0), (1, 0x40), (0, 0x80)]:
            with self.assertRaisesRegex(AuditInputError, 'windows_acl_not_supported'):
                validate_acl(SID, SID, True, [Ace(kind, flags, 1, SID)])

    def test_only_ordinary_medium_interactive_tokens_are_accepted(self):
        for kind in (2, 10, 11, 12):
            validate_token(replace(USER, logon_kind=kind))
        for change in [dict(sid='S-1-5-18'), dict(sid='S-1-5-19'), dict(kind=2), dict(elevation_type=2),
            dict(elevated=1), dict(integrity='S-1-16-12288'), dict(integrity='S-1-16-4096'),
            dict(ui_access=1), dict(app_container=1), dict(restricted=1), dict(session=0), dict(process_session=4),
            dict(logon_session=4), dict(logon_sid='S-1-1-0')]:
            with self.subTest(change=change), self.assertRaisesRegex(AuditInputError, 'windows_interactive_user_required'):
                validate_token(replace(USER, **change))
        for kind in (0, 3, 4, 5, 8, 9, 13):
            with self.assertRaisesRegex(AuditInputError, 'windows_interactive_user_required'):
                validate_token(replace(USER, logon_kind=kind))

    def test_ambiguous_remote_or_device_paths_never_reach_win32_open(self):
        for value in ['C:secret.csv', r'\\server\share\secret.csv', r'\\?\C:\secret.csv',
            r'\\.\NUL', r'C:\a\..\secret.csv', r'C:\a\.\secret.csv', r'C:\a\file.csv:stream',
            'C:\\a\\trailing. ', r'C:\a\NUL.csv', r'C:\a\COM1', r'C:\a\LPT².txt',
            'C:\\a\\', 'C:\\a\\bad\x00.csv', r'C:\a\*.csv', r'C:\a\CONIN$', r'C:\a\CONOUT$']:
            with self.subTest(value=value), self.assertRaisesRegex(AuditInputError, 'windows_local_ntfs_required'):
                local_path(value)
        self.assertEqual(r'C:\Users\User\Private\export.csv', local_path('C:/Users/User/Private/export.csv'))

    @unittest.skipIf(sys.platform == 'win32', 'Foreign-runtime guard model')
    def test_fake_os_name_cannot_activate_windows_file_access_on_posix(self):
        with patch('password_audit.windows_api.os.name', 'nt'):
            with self.assertRaisesRegex(AuditInputError, 'platform_file_privacy_not_qualified'):
                runtime()
            with self.assertRaisesRegex(AuditInputError, 'platform_file_privacy_not_qualified'):
                private_text('/SYNTHETIC-NOT-OPENED', 100)


class WindowsHandleTests(unittest.TestCase):
    def test_acl_is_parsed_from_handle_and_all_allocated_security_data_is_freed(self):
        security, kernel = MagicMock(), MagicMock()
        raw = bytearray(28)
        raw[8:16] = b'\0\0\x14\0\1\0\0\0'  # ALLOW, 20 bytes, FILE_READ_DATA.
        raw[16:28] = b'\1\1' + b'\0' * 5 + b'\1' + b'\0' * 4  # Everyone SID.
        buffer = c.create_string_buffer(bytes(raw))
        base, location = c.addressof(buffer), [8]
        def get_security(handle, kind, flags, owner, _group, acl, _sacl, descriptor):
            self.assertEqual((19, 1, 5), (handle, kind, flags))
            owner._obj.value, acl._obj.value, descriptor._obj.value = 123, base, 777
            return 0
        def get_dacl(_descriptor, present, acl, _defaulted):
            present._obj.value, acl._obj.value = 1, base
            return True
        def get_information(_acl, info, _size, kind):
            self.assertEqual(2, kind)
            info[0], info[1], info[2] = 1, 28, 0
            return True
        def get_ace(_acl, _index, pointer):
            pointer._obj.value = base + location[0]
            return True
        security.GetSecurityInfo.side_effect = get_security
        security.GetSecurityDescriptorDacl.side_effect = get_dacl
        security.GetAclInformation.side_effect = get_information
        security.GetAce.side_effect = get_ace
        with patch('password_audit.windows_acl.api', return_value={'advapi32': security, 'kernel32': kernel}), \
                patch('password_audit.windows_acl.sid_text', side_effect=lambda pointer, **_kw: SID if pointer == 123 else 'S-1-1-0'):
            with self.assertRaisesRegex(AuditInputError, 'private_windows_acl_required'): check_acl(19, SID)
            self.assertEqual(777, kernel.LocalFree.call_args.args[0].value)
            for offset in (0, 24, 128):
                location[0] = offset
                with self.assertRaisesRegex(AuditInputError, 'windows_security_unverifiable'): check_acl(19, SID)

    def test_only_fixed_ntfs_with_persistent_acl_is_accepted(self):
        kernel = MagicMock()
        filesystem, flags = ['NTFS'], [8]
        kernel.GetDriveTypeW.return_value = 3
        def volume(_handle, _name, _length, _serial, _maximum, rights, name, _size):
            name.value, rights._obj.value = filesystem[0], flags[0]
            return True
        kernel.GetVolumeInformationByHandleW.side_effect = volume
        with patch('password_audit.windows_files.api', return_value={'kernel32': kernel}):
            _local_ntfs(19, 'C:\\private\\export.csv')
            for name in ('ReFS', 'FAT32', 'exFAT', 'NTFS-REMOTE'):
                filesystem[0] = name
                with self.assertRaisesRegex(AuditInputError, 'windows_local_ntfs_required'): _local_ntfs(19, 'C:\\a')
            filesystem[0], flags[0] = 'NTFS', 0
            with self.assertRaisesRegex(AuditInputError, 'windows_local_ntfs_required'): _local_ntfs(19, 'C:\\a')
            flags[0], kernel.GetDriveTypeW.return_value = 8, 4
            with self.assertRaisesRegex(AuditInputError, 'windows_local_ntfs_required'): _local_ntfs(19, 'C:\\a')

    def test_thread_impersonation_and_unknown_token_error_fail_before_process_token_access(self):
        security, kernel = MagicMock(), MagicMock()
        with patch('password_audit.windows_session.api', return_value={'advapi32': security, 'kernel32': kernel}), \
                patch('password_audit.windows_session.c.get_last_error', create=True, return_value=5):
            security.OpenThreadToken.return_value = True
            with self.assertRaisesRegex(AuditInputError, 'windows_interactive_user_required'): current_user()
            kernel.CloseHandle.assert_called_once()
            security.OpenProcessToken.assert_not_called()
            security.OpenThreadToken.return_value = False
            with self.assertRaisesRegex(AuditInputError, 'windows_security_unverifiable'): current_user()
            security.OpenProcessToken.assert_not_called()

    def test_file_type_reparse_links_and_directory_are_verified_on_handle(self):
        kernel = MagicMock()
        kernel.GetFileType.return_value = 1
        attributes, links = [0], [1]
        def info(handle, pointer):
            self.assertEqual(19, handle)
            pointer._obj.attributes, pointer._obj.links = attributes[0], links[0]
            return True
        kernel.GetFileInformationByHandle.side_effect = info
        with patch('password_audit.windows_files.api', return_value={'kernel32': kernel}):
            _info(19)
            for flags, count in [(0x400, 1), (0x10, 1), (0, 2), (0x1000, 1)]:
                attributes[0], links[0] = flags, count
                with self.assertRaisesRegex(AuditInputError, 'unsafe_windows_file'): _info(19)
            kernel.GetFileType.return_value = 3
            with self.assertRaisesRegex(AuditInputError, 'windows_security_unverifiable'): _info(19)

    def test_ancestors_are_held_without_delete_sharing_and_all_released_on_reparse_refusal(self):
        with patch('password_audit.windows_files._open', side_effect=[11, 12, 13]) as opened, \
                patch('password_audit.windows_files._info') as info, \
                patch('password_audit.windows_files._same_path'), patch('password_audit.windows_files._local_ntfs'), \
                patch('password_audit.windows_files._close_parents') as close:
            info.side_effect = [None, None, AuditInputError('unsafe_windows_file')]
            with self.assertRaisesRegex(AuditInputError, 'unsafe_windows_file'): _parents(r'C:\Users\User\export.csv')
            self.assertEqual([11, 12, 13], close.call_args.args[0])
            self.assertEqual(3, opened.call_count)
            self.assertTrue(all(call.args[2] == 3 for call in opened.call_args_list))

    def test_creation_security_is_supplied_before_first_write_and_validation_failure_deletes_by_handle(self):
        libraries = {'kernel32': MagicMock()}
        with patch('password_audit.windows_files.current_user', return_value=USER), \
                patch('password_audit.windows_files._parents', return_value=[11]), \
                patch('password_audit.windows_files.check_acl'), \
                patch('password_audit.windows_files.private_descriptor', return_value=c.c_void_p(22)), \
                patch('password_audit.windows_files.api', return_value=libraries), \
                patch('password_audit.windows_files._open', return_value=33) as opened, \
                patch.object(NativeFile, 'check', side_effect=AuditInputError('private_windows_acl_required')), \
                patch.object(NativeFile, 'rollback', return_value=True) as rollback:
            with self.assertRaisesRegex(AuditInputError, 'private_windows_acl_required'):
                open_private(r'C:\Private\result.json', output=True)
            path, access, share, creation, attributes = opened.call_args.args
            self.assertEqual((0, 1, 22, 0), (share, creation, attributes._obj.descriptor, attributes._obj.inherit))
            self.assertTrue(access & 0x10000)
            rollback.assert_called_once()

    def test_rollback_marks_original_handle_for_deletion_before_closing(self):
        kernel = MagicMock()
        native = NativeFile(31, [11, 12], USER, r'C:\Private\new.json')
        with patch('password_audit.windows_files.api', return_value={'kernel32': kernel}):
            self.assertTrue(native.rollback())
        self.assertEqual('SetFileInformationByHandle', kernel.method_calls[0][0])
        self.assertEqual((31, 4), kernel.method_calls[0].args[:2])
        self.assertEqual([31, 12, 11], [call.args[0] for call in kernel.CloseHandle.call_args_list])
        self.assertIsNone(native.handle)

    def test_reader_limits_and_duplicate_identity_fail_before_secret_processing(self):
        native = MagicMock()
        native.check.return_value = (4, 42)
        native.read.return_value = b'synthetic'
        with patch('password_audit.windows_files.open_private', return_value=native):
            self.assertEqual('synthetic', read_private_text(r'C:\Private\a.csv', 100, seen=set()))
            native.read.reset_mock()
            with self.assertRaisesRegex(AuditInputError, 'duplicate_export_file'):
                read_private_text(r'C:\Private\alias.csv', 100, seen={(4, 42)})
            native.read.assert_not_called()
            native.close.assert_called()

    def test_readfile_cannot_bypass_limit_using_short_reads(self):
        kernel = MagicMock()
        pending = [b'abc', b'def']
        def read(_handle, buffer, capacity, count, _overlapped):
            chunk = pending.pop(0)[:capacity] if pending else b''
            c.memmove(buffer, chunk, len(chunk))
            count._obj.value = len(chunk)
            return True
        kernel.ReadFile.side_effect = read
        native = NativeFile(19, [], USER, r'C:\Private\export.csv')
        with patch('password_audit.windows_files.api', return_value={'kernel32': kernel}):
            with self.assertRaisesRegex(AuditInputError, 'input_size_limit'): native.read(4)
            pending[:] = [b'ab', b'cd']
            self.assertEqual(b'abcd', native.read(4))

    def test_cleanup_failure_is_distinct_and_other_reservations_are_still_rolled_back(self):
        first, second = MagicMock(), MagicMock()
        first.rollback.return_value = False
        with patch('password_audit.windows_output.open_private', side_effect=[first, second]):
            with self.assertRaisesRegex(AuditInputError, 'output_cleanup_incomplete'):
                with WindowsOutputs({'first': 'first', 'second': 'second'}):
                    raise KeyboardInterrupt
        first.rollback.assert_called_once()
        second.rollback.assert_called_once()

    def test_failure_of_second_reservation_rolls_back_first_before_reading(self):
        native = MagicMock()
        with patch('password_audit.windows_output.open_private', side_effect=[native, FileExistsError('output_exists')]):
            with self.assertRaises(FileExistsError):
                with WindowsOutputs({'result': 'first', 'scope': 'existing'}): pass
        native.rollback.assert_called_once()
        native.write.assert_not_called()

    def test_all_outputs_stay_open_until_final_privacy_checks_pass(self):
        first, second = MagicMock(), MagicMock()
        with patch('password_audit.windows_output.open_private', side_effect=[first, second]):
            with self.assertRaisesRegex(AuditInputError, 'private_windows_acl_required'):
                with WindowsOutputs({'result': 'first', 'scope': 'second'}) as outputs:
                    outputs.write('result', {'safe': True})
                    outputs.write('scope', {'safe': True})
                    second.check.side_effect = AuditInputError('private_windows_acl_required')
        first.close.assert_not_called()
        first.rollback.assert_called_once()
        second.rollback.assert_called_once()

    def test_locked_disconnected_or_piped_console_is_refused(self):
        kernel, desktop, wts = MagicMock(), MagicMock(), MagicMock()
        state = c.c_uint32(0)
        def query(_server, session, kind, pointer, size):
            self.assertEqual((3, 8), (session, kind))
            pointer._obj.value, size._obj.value = c.addressof(state), 4
            return True
        wts.WTSQuerySessionInformationW.side_effect = query
        desktop.GetProcessWindowStation.return_value = 11
        desktop.GetThreadDesktop.return_value = 12
        desktop.OpenInputDesktop.return_value = 13
        flags = c.create_string_buffer(b'\0' * 8 + b'\1\0\0\0', 12)
        streams = [MagicMock() for _ in range(3)]
        for number, stream in enumerate(streams):
            stream.isatty.return_value = True
            stream.fileno.return_value = number
        kernel.GetStdHandle.side_effect = [101, 102, 103]
        with patch('password_audit.windows_session.current_user', return_value=USER), \
                patch('password_audit.windows_session.api', return_value={'kernel32': kernel, 'user32': desktop, 'wtsapi32': wts}), \
                patch('password_audit.windows_session._object_information', return_value=flags), \
                patch('password_audit.windows_session._object_name', side_effect=lambda handle: 'WinSta0' if handle == 11 else 'Default'), \
                patch.multiple('password_audit.windows_session.sys', stdin=streams[0], stdout=streams[1], stderr=streams[2]), \
                patch.dict(sys.modules, {'msvcrt': SimpleNamespace(get_osfhandle=lambda fd: 101 + fd)}):
            require_windows_terminal()
            state.value = 4  # WTSDisconnected.
            with self.assertRaisesRegex(AuditInputError, 'windows_active_desktop_required'): require_windows_terminal()
            state.value = 0
            desktop.OpenInputDesktop.return_value = 0
            with self.assertRaisesRegex(AuditInputError, 'windows_active_desktop_required'): require_windows_terminal()
            desktop.OpenInputDesktop.return_value = 13
            streams[0].isatty.return_value = False
            with self.assertRaisesRegex(AuditInputError, 'private_terminal_required'): require_windows_terminal()


if __name__ == '__main__':
    unittest.main()
