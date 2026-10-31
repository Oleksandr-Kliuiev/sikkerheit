"""Untrusted non-secret request metadata cannot authorize or redirect an export audit."""
import json
import contextlib
import io
import os
from pathlib import Path
import sys
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit import runtime_entry, session
from password_audit.readers import AuditInputError
from password_audit.runtime_manifest import RuntimeInputError
from password_audit.session_request import load_session_request, request_document

ORG = '00000000-0000-4000-8000-000000000001'
REQUEST = {'schemaVersion': 'password-audit-session-request-v1',
    'requestId': '00000000-0000-4000-8000-000000000002', 'organizationId': ORG,
    'language': 'en', 'minimumLength': 20}


class SessionRequestTests(unittest.TestCase):
    def test_exact_metadata_roundtrip_and_closed_fields(self):
        self.assertEqual(REQUEST, request_document(json.dumps(REQUEST).encode()))
        invalid = [None, [], {}, {**REQUEST, 'command': 'SYNTHETIC-COMMAND-CANARY'},
            {**REQUEST, 'accounts': ['SYNTHETIC-ACCOUNT-CANARY']},
            {**REQUEST, 'paths': ['SYNTHETIC-CSV-PATH-CANARY']},
            {**REQUEST, 'engagementApproved': True}, {**REQUEST, 'schemaVersion': 'other'}]
        invalid.extend({k: v for k, v in REQUEST.items() if k != missing} for missing in REQUEST)
        for value in invalid:
            with self.subTest(value=value), self.assertRaisesRegex(AuditInputError, '^invalid_session_request$'):
                request_document(json.dumps(value).encode())

    def test_duplicate_json_nonfinite_large_or_nonbytes_metadata_is_refused(self):
        raw = json.dumps(REQUEST)
        values = [raw, b'', b' ' * 4097, b'\xff', b'{invalid',
            raw.replace('"minimumLength": 20', '"minimumLength": NaN').encode(),
            raw.replace('"minimumLength": 20', '"minimumLength": 20, "minimumLength": 8').encode()]
        for value in values:
            with self.subTest(value=repr(value)[:80]), self.assertRaisesRegex(AuditInputError, '^invalid_session_request$'):
                request_document(value)

    def test_types_bounds_canonical_uuids_and_supported_languages_are_required(self):
        for key, values in {
            'minimumLength': [True, False, 7, 129, 20.0, '20', None],
            'language': ['ru', 'EN', '', None, ['en']],
            'requestId': ['', None, '00000000-0000-0000-0000-000000000000',
                '00000000-0000-4000-8000-00000000000A'],
            'organizationId': [1, ORG.upper().replace('000001', '00000A'), 'other'],
        }.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaisesRegex(AuditInputError, '^invalid_session_request$'):
                    request_document(json.dumps({**REQUEST, key: value}).encode())
        for minimum in (8, 128):
            self.assertEqual(minimum, request_document(json.dumps({**REQUEST, 'minimumLength': minimum}).encode())['minimumLength'])

    def test_ordinary_download_permissions_are_accepted_but_links_and_directories_are_not(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / 'request.json'
            path.write_text(json.dumps(REQUEST)); path.chmod(0o644)
            self.assertEqual(REQUEST, load_session_request(path))
            for bad in (root, root / 'missing.json', Path('relative-request.json')):
                with self.subTest(path=str(bad)), self.assertRaisesRegex(AuditInputError, '^invalid_session_request$'):
                    load_session_request(bad)
            if hasattr(os, 'symlink'):
                alias = root / 'alias.json'; alias.symlink_to(path)
                with self.assertRaisesRegex(AuditInputError, '^invalid_session_request$'):
                    load_session_request(alias)
            path.write_bytes(b' ' * 4097)
            with self.assertRaisesRegex(AuditInputError, '^invalid_session_request$'):
                load_session_request(path)

    def test_user_terminal_guard_precedes_reading_request_or_exports(self):
        with patch.object(session, 'require_user_terminal', side_effect=AuditInputError('private_terminal_required')), \
                patch.object(session, 'load_session_request') as read, patch.object(session, 'execute_plan') as execute, \
                patch.object(session.Terminal, 'say'):
            self.assertEqual(1, session.main(['--session-request', '/SYNTHETIC-NOT-OPENED.json']))
        read.assert_not_called(); execute.assert_not_called()

    def test_request_language_cannot_be_overridden_and_request_does_not_read_exports(self):
        with patch.object(session, 'require_user_terminal'), patch.object(session, 'load_session_request') as read, \
                patch.object(session, 'collect_plan') as collect, patch.object(session.Terminal, 'say'):
            self.assertEqual(1, session.main(['--session-request', '/request.json', '--language', 'nb']))
        read.assert_not_called(); collect.assert_not_called()
        with self.assertRaisesRegex(AuditInputError, '^invalid_arguments$'):
            session.main(['--session-request', '/request.json', '--organization-id', ORG])

    def test_runtime_candidate_request_cannot_bypass_readiness_or_engagement(self):
        with patch.object(runtime_entry, 'verify_tree', return_value={'readyForRealExports': False}), \
                patch.object(runtime_entry, 'require_exact_process'), patch.object(runtime_entry, 'run_local_session') as run:
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_release_gates_open$'):
                runtime_entry.main(['--run', '--manifest-sha256', 'a' * 64,
                    '--session-request', '/request.json', '--engagement-approved'])
        run.assert_not_called()
        with patch.object(session, 'require_user_terminal') as terminal:
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_engagement_approval_required$'):
                runtime_entry.run_local_session({}, None, 'en', False, '/request.json')
        terminal.assert_not_called()

    def test_runtime_request_is_run_only_and_cannot_override_organization_or_language(self):
        for args in (['--verify-only', '--session-request', '/request.json'],
                     ['--qualify-console', '--session-request', '/request.json'],
                     ['--run', '--session-request', '/request.json', '--organization-id', ORG],
                     ['--run', '--session-request', '/request.json', '--language', 'en']):
            with self.subTest(args=args), self.assertRaisesRegex(RuntimeInputError, '^runtime_invalid_arguments$'):
                runtime_entry.main([*args, '--manifest-sha256', 'a' * 64])

    def test_released_runtime_routes_request_to_existing_wizard_without_extra_authority(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'request.json'
            path.write_text(json.dumps({**REQUEST, 'language': 'nn'})); path.chmod(0o644)
            manifest = {'readyForRealExports': True, 'releaseReview': {'qualifiedApplications': ['chrome']}}
            original = list(session.APPLICATIONS)

            def wizard(args):
                self.assertEqual(['--session-request', str(path)], args)
                self.assertIn('chrome', session.APPLICATIONS)
                self.assertNotIn('firefox', session.APPLICATIONS)
                return 2

            with patch.object(runtime_entry, 'verify_tree', return_value=manifest), \
                    patch.object(runtime_entry, 'require_exact_process'), patch.object(session, 'require_user_terminal'), \
                    patch.object(session, 'main', side_effect=wizard), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(2, runtime_entry.main(['--run', '--manifest-sha256', 'a' * 64,
                    '--session-request', str(path), '--engagement-approved']))
            self.assertEqual(original, session.APPLICATIONS)
            self.assertIn(runtime_entry.TRUST_MESSAGES['nn'], output.getvalue())
            self.assertNotIn(str(path), output.getvalue())

    @unittest.skipUnless(os.name == 'posix', 'Actual no-follow nonblocking POSIX file opens')
    def test_regular_file_swapped_to_fifo_or_symlink_is_rejected_without_hanging_or_leaking_fd(self):
        child = r'''
from pathlib import Path
import sys,os,json,tempfile
from unittest.mock import patch
sys.path.insert(0,sys.argv[1])
from password_audit import session_request as reader
from password_audit.readers import AuditInputError
kind=sys.argv[2]
with tempfile.TemporaryDirectory() as folder:
 target=Path(folder)/'request.json';target.write_bytes(b'{"synthetic":true}')
 other=Path(folder)/'other.json';other.write_bytes(b'{"synthetic":true}')
 original_lstat=Path.lstat;original_open=os.open;original_close=os.close
 state={'swapped':False,'held':set(),'flags':[],'closed':0}
 def swapped_lstat(path,*args,**kwargs):
  info=original_lstat(path,*args,**kwargs)
  if path==target and not state['swapped']:
   target.unlink()
   if kind=='fifo':os.mkfifo(target)
   else:target.symlink_to(other)
   state['swapped']=True
  return info
 def tracked_open(path,flags,*args,**kwargs):
  state['flags'].append(flags);descriptor=original_open(path,flags,*args,**kwargs)
  state['held'].add(descriptor);return descriptor
 def tracked_close(descriptor):
  original_close(descriptor);state['held'].discard(descriptor);state['closed']+=1
 rejected=False
 with patch.object(Path,'lstat',swapped_lstat),patch.object(os,'open',tracked_open),patch.object(os,'close',tracked_close):
  try:reader.load_session_request(target)
  except AuditInputError as error:rejected=str(error)=='invalid_session_request'
 assert rejected and state['swapped'] and not state['held']
 assert state['flags'] and all(flags & os.O_NOFOLLOW and flags & os.O_NONBLOCK for flags in state['flags'])
 assert state['closed']==(1 if kind=='fifo' else 0)
 print(json.dumps({'rejected':rejected,'heldDescriptors':len(state['held']),'nonblockingNoFollow':True}))
'''
        for kind in ('fifo', 'symlink'):
            with self.subTest(kind=kind):
                result = subprocess.run([sys.executable, '-I', '-c', child,
                    str(Path(__file__).resolve().parents[3] / 'tools'), kind],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual({'rejected': True, 'heldDescriptors': 0, 'nonblockingNoFollow': True}, json.loads(result.stdout))

    def test_windows_metadata_open_uses_native_held_handles_and_closes_on_rejection_without_private_acl(self):
        from password_audit import session_request as reader, windows_files
        payload = json.dumps(REQUEST).encode()
        info = SimpleNamespace(size_high=0, size_low=len(payload), volume=7,
            index_high=0, index_low=23, times=(0,) * 6)
        native_close = windows_files.NativeFile.close
        for outcome in ('valid', 'access_time', 'write_time', 'read_error', 'close_error', 'size_error'):
            closed_handles = []
            def close_handle(handle):
                closed_handles.append(handle)
                return outcome != 'close_error'
            kernel = SimpleNamespace(CloseHandle=close_handle)
            inspect = SimpleNamespace(**vars(info))
            if outcome == 'size_error': inspect.size_low = 4097
            after = SimpleNamespace(**vars(inspect))
            if outcome == 'access_time': after.times = (0, 0, 1, 1, 0, 0)
            if outcome == 'write_time': after.times = (0, 0, 0, 0, 1, 1)
            with self.subTest(outcome=outcome), patch.object(windows_files, '_parents', return_value=[1, 2]), \
                    patch.object(windows_files, '_open', return_value=3) as opened, \
                    patch.object(windows_files, '_info', side_effect=[inspect, after]), \
                    patch.object(windows_files, '_same_path'), patch.object(windows_files, '_local_ntfs'), \
                    patch.object(windows_files, 'check_acl') as acl, \
                    patch.object(windows_files, 'api', return_value={'kernel32': kernel}), \
                    patch.object(windows_files.NativeFile, 'read', return_value=payload,
                        side_effect=ValueError() if outcome == 'read_error' else None) as read, \
                    patch.object(windows_files.NativeFile, 'close', autospec=True, side_effect=native_close) as closed:
                if outcome in ('valid', 'access_time'):
                    self.assertEqual(payload, reader._windows_request_bytes(r'C:\Users\Bruker\Downloads\request.json'))
                    read.assert_called_once_with(4096)
                else:
                    with self.assertRaises(ValueError):
                        reader._windows_request_bytes(r'C:\Users\Bruker\Downloads\request.json')
                opened.assert_called_once_with(r'C:\Users\Bruker\Downloads\request.json', 0x80000000, 1)
                closed.assert_called_once()
                self.assertEqual([3, 2, 1], closed_handles)
                acl.assert_not_called()


if __name__ == '__main__':
    unittest.main()
