"""Real pseudo-terminal process with synthetic exports; network calls are denied inside the child."""
import errno
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from password_audit.session import APPLICATIONS, MESSAGES

ORG = '00000000-0000-4000-8000-000000000001'
ACCOUNT = 'SYNTHETIC-TERMINAL-ACCOUNT-CANARY@example.test'
SECRET = 'SYNTHETIC-TERMINAL-PASSWORD-CANARY-ONLY'
CHILD = '''import runpy, socket, sys
def deny(*args, **kwargs):
    raise RuntimeError('network_forbidden')
socket.socket.connect = deny
socket.create_connection = deny
socket.getaddrinfo = deny
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
'''


def terminal_session(language, steps, *, attach_terminal=True, via_launcher=False, background=False, session_request=None):
    import pty
    master, slave = pty.openpty()
    bootstrap = '''import sys
if sys.platform == 'linux' and ATTACH:
    import fcntl, termios
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
'''.replace('ATTACH', repr(attach_terminal))
    if background:
        bootstrap += '''import os
child = os.fork()
if child:
    _, status = os.waitpid(child, 0)
    os._exit(os.waitstatus_to_exitcode(status))
os.setpgid(0, 0)
'''
    if via_launcher:
        bootstrap += '''import os
os.execv('/bin/sh', ['sh', sys.argv[1], *sys.argv[2:]])
'''
    else:
        bootstrap += CHILD
    target = ROOT / ('tools/password_audit/run-linux.sh' if via_launcher else 'tools/password_audit/session.py')
    arguments = ['--session-request', str(session_request)] if session_request else ['--organization-id', ORG, '--language', language]
    process = subprocess.Popen([sys.executable, '-I', '-c', bootstrap, str(target), *arguments],
        stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)
    transcript = bytearray()
    position = 0
    deadline = time.monotonic() + 15

    def read():
        if time.monotonic() >= deadline:
            raise AssertionError('Synthetic terminal session timed out')
        if not select.select([master], [], [], 0.1)[0]:
            return True
        try:
            chunk = os.read(master, 65536)
        except OSError as error:
            if error.errno == errno.EIO:
                return False
            raise
        transcript.extend(chunk)
        if len(transcript) > 1024 * 1024:
            raise AssertionError('Synthetic terminal output exceeded its limit')
        return bool(chunk)

    try:
        for prompt, answer in steps:
            expected = prompt.encode('utf-8')
            while expected not in transcript[position:]:
                if not read():
                    raise AssertionError('Synthetic terminal ended before the expected prompt')
            position = transcript.index(expected, position) + len(expected)
            if answer is None:
                process.send_signal(signal.SIGINT)
                break
            os.write(master, answer.encode('utf-8') + b'\n')
        while read():
            if process.poll() is not None and not select.select([master], [], [], 0)[0]:
                break
        return process.wait(timeout=2), transcript.decode('utf-8', errors='replace')
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=2)
        os.close(master)


def steps(language, first, second, result, scope='', confirm='RUN', request=False):
    text = MESSAGES[language]
    values = [('account', {'number': 1}, ACCOUNT), ('account', {'number': 2}, ''),
        ('service', {'number': 1}, 'app.example.test'), ('service', {'number': 2}, 'mail.example.test'),
        ('service', {'number': 3}, ''), ('application_choice', {'number': 1}, '1'), ('export_path', {}, str(first)),
        ('more', {}, 'y'), ('application_choice', {'number': 2}, str(APPLICATIONS.index('firefox') + 1)),
        ('export_path', {}, str(second)), ('more', {}, 'n'), ('minimum', {}, ''), ('blocklist_path', {}, ''),
        ('corpus_path', {}, ''), ('result_path', {}, str(result)), ('scope_path', {}, str(scope)), ('confirm', {}, confirm)]
    return [(text[key].format(**arguments), value) for key, arguments, value in values if not (request and key == 'minimum')]


@unittest.skipUnless(os.name == 'posix' and sys.platform in ('darwin', 'linux') and os.getuid() != 0,
    'Real hidden terminal and private files require a non-root qualified POSIX user')
class TerminalSessionTests(unittest.TestCase):
    def test_portal_request_real_terminal_run_preserves_local_consent_and_result_v2(self):
        for language in MESSAGES:
            with self.subTest(language=language), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                first, second, result, request = (root / name for name in ('FIRST.csv', 'SECOND.csv', 'result.json', 'request.json'))
                for path, service in ((first, 'app.example.test'), (second, 'mail.example.test')):
                    path.write_text(f'url,username,password\nhttps://{service},{ACCOUNT},{SECRET}\n'); path.chmod(0o600)
                metadata = {'schemaVersion': 'password-audit-session-request-v1', 'organizationId': ORG,
                    'requestId': '00000000-0000-4000-8000-000000000002', 'language': language, 'minimumLength': 64}
                request.write_text(json.dumps(metadata)); request.chmod(0o644)
                status, transcript = terminal_session(language, steps(language, first, second, result, request=True), session_request=request)
                self.assertEqual(0, status)
                self.assertIn(MESSAGES[language]['request_loaded'].format(request=metadata['requestId'],
                    organization=ORG, language=language, minimum=64), transcript)
                self.assertIn(MESSAGES[language]['preview'].format(organization=ORG, accounts=1, services=2,
                    sources=2, files=2, minimum=64).replace('\n', '\r\n'), transcript)
                for canary in (ACCOUNT, SECRET, str(root), first.name, second.name):
                    self.assertNotIn(canary, transcript)
                data = json.loads(result.read_text())
                self.assertEqual('password-audit-local-v2', data['schemaVersion'])
                self.assertEqual(ORG, data['organizationId'])
                self.assertEqual(64, data['policy']['minimumLength'])
                self.assertEqual(2, data['summary']['policyFlaggedEntries'])
                self.assertEqual(2, data['summary']['reusedEntries'])
                self.assertIsNone(data['summary']['exposedEntries'])
                self.assertNotIn('requestId', data)
                self.assertEqual(0o600, result.stat().st_mode & 0o777)
                self.assertEqual(0o644, request.stat().st_mode & 0o777)
                evidence = os.environ.get('SIKKERHEIT_SESSION_PROOF_ROOT')
                if evidence:
                    folder = Path(evidence); folder.mkdir(parents=True, exist_ok=True)
                    (folder / f'request-terminal-{language}.txt').write_text(transcript)
                    (folder / f'request-result-{language}.json').write_text(result.read_text())
                    (folder / f'request-input-{language}.json').write_text(request.read_text())

    def test_portal_request_cannot_skip_run_or_open_unselected_missing_exports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); request, result = root / 'request.json', root / 'result.json'
            request.write_text(json.dumps({'schemaVersion': 'password-audit-session-request-v1',
                'organizationId': ORG, 'requestId': '00000000-0000-4000-8000-000000000002',
                'language': 'en', 'minimumLength': 20})); request.chmod(0o644)
            status, transcript = terminal_session('en', steps('en', root/'NEVER-OPEN-1.csv', root/'NEVER-OPEN-2.csv',
                result, confirm='no', request=True), session_request=request)
            self.assertEqual(2, status)
            self.assertIn(MESSAGES['en']['cancelled'], transcript)
            self.assertEqual({'request.json'}, {p.name for p in root.iterdir()})

    def test_real_hidden_input_and_result_roundtrip_in_all_three_languages(self):
        for language in MESSAGES:
            with self.subTest(language=language), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                first, second, result = (root / name for name in ('SYNTHETIC-FIRST.csv', 'SYNTHETIC-SECOND.csv', 'result.json'))
                for path, service in ((first, 'app.example.test'), (second, 'mail.example.test')):
                    path.write_text(f'url,username,password\nhttps://{service},{ACCOUNT},{SECRET}\n')
                    path.chmod(0o600)
                scope = root / 'scope.json' if language == 'en' else ''
                status, transcript = terminal_session(language, steps(language, first, second, result, scope))
                self.assertEqual(0, status)
                self.assertIn(MESSAGES[language]['saved'], transcript)
                for canary in (ACCOUNT, SECRET, str(root), first.name, second.name):
                    self.assertNotIn(canary, transcript)
                data = json.loads(result.read_text())
                self.assertEqual('password-audit-local-v2', data['schemaVersion'])
                self.assertEqual(2, data['summary']['reusedEntries'])
                self.assertIsNone(data['summary']['exposedEntries'])
                self.assertEqual(0o600, result.stat().st_mode & 0o777)
                if scope:
                    self.assertEqual([ACCOUNT], json.loads(scope.read_text())['accounts'])
                else:
                    self.assertEqual({first.name, second.name, result.name}, {path.name for path in root.iterdir()})
                # Optional, synthetic-only evidence for local review and the existing Portal validator.
                evidence = os.environ.get('SIKKERHEIT_SESSION_PROOF_ROOT')
                if evidence:
                    folder = Path(evidence)
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / f'terminal-{language}.txt').write_text(transcript)
                    (folder / f'result-{language}.json').write_text(result.read_text())

    def test_decline_never_opens_nonexistent_exports_or_creates_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, scope = root / 'result.json', root / 'scope.json'
            status, transcript = terminal_session('en', steps('en', root / 'NEVER-OPEN-1.csv', root / 'NEVER-OPEN-2.csv', result, scope, 'no'))
            self.assertEqual(2, status)
            self.assertIn(MESSAGES['en']['cancelled'], transcript)
            self.assertEqual([], list(root.iterdir()))
            self.assertNotIn(str(root), transcript)

    def test_interrupt_during_selection_is_a_clean_cancel_without_input_echo(self):
        status, transcript = terminal_session('en', [(MESSAGES['en']['account'].format(number=1), None)])
        self.assertEqual(2, status)
        self.assertIn(MESSAGES['en']['cancelled'], transcript)
        self.assertNotIn('Traceback', transcript)


class NoninteractiveSessionTests(unittest.TestCase):
    def test_piped_process_fails_before_requesting_or_echoing_account_input(self):
        result = subprocess.run([sys.executable, '-I', str(ROOT / 'tools/password_audit/session.py'),
            '--organization-id', ORG, '--language', 'en'], input=ACCOUNT + '\n' + SECRET, capture_output=True, text=True, timeout=5)
        self.assertEqual(1, result.returncode)
        output = result.stdout + result.stderr
        self.assertNotIn(ACCOUNT, output)
        self.assertNotIn(SECRET, output)
        self.assertNotIn('Traceback', output)
        self.assertNotIn(MESSAGES['en']['account'].format(number=1), output)


if __name__ == '__main__':
    unittest.main()
