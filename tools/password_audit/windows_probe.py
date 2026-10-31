"""Opt-in synthetic qualification in an existing unlocked, ordinary Windows console.

Writes only inside its new private QA directory. Input events target this probe's own
console, never the user's keyboard, browser, vault or another application's window.
"""
import ctypes as c
from ctypes import wintypes as w
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from uuid import uuid4

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.private_output import write_private_json
from password_audit.readers import AuditInputError, private_text
from password_audit.session import require_user_terminal
from password_audit.windows_files import open_private
from password_audit.windows_session import current_user


class Key(c.Structure):
    _fields_ = [('down', w.BOOL), ('repeat', w.WORD), ('vk', w.WORD), ('scan', w.WORD),
        ('character', w.WCHAR), ('control', w.DWORD)]


class Event(c.Union):
    _fields_ = [('key', Key), ('padding', c.c_byte * 16)]


class Input(c.Structure):
    _fields_ = [('kind', w.WORD), ('event', Event)]


class Coord(c.Structure):
    _fields_ = [('x', c.c_short), ('y', c.c_short)]


class Rect(c.Structure):
    _fields_ = [('left', c.c_short), ('top', c.c_short), ('right', c.c_short), ('bottom', c.c_short)]


class Screen(c.Structure):
    _fields_ = [('size', Coord), ('cursor', Coord), ('attributes', w.WORD), ('window', Rect), ('maximum', Coord)]


def console_api():
    kernel = c.WinDLL('kernel32', use_last_error=True)
    kernel.GetStdHandle.restype, kernel.GetStdHandle.argtypes = w.HANDLE, [w.DWORD]
    kernel.WriteConsoleInputW.restype, kernel.WriteConsoleInputW.argtypes = w.BOOL, [w.HANDLE, c.POINTER(Input), w.DWORD, c.POINTER(w.DWORD)]
    kernel.GetConsoleScreenBufferInfo.restype, kernel.GetConsoleScreenBufferInfo.argtypes = w.BOOL, [w.HANDLE, c.POINTER(Screen)]
    kernel.ReadConsoleOutputCharacterW.restype, kernel.ReadConsoleOutputCharacterW.argtypes = w.BOOL, [w.HANDLE, w.LPWSTR, w.DWORD, Coord, c.POINTER(w.DWORD)]
    return kernel


def inject(kernel, text):
    events = (Input * (2 * len(text)))()
    for i, char in enumerate(text):
        for offset, down in enumerate((True, False)):
            events[2 * i + offset] = Input(1, Event(key=Key(down, 1, 0, 0, char, 0)))
    written = w.DWORD()
    if not kernel.WriteConsoleInputW(kernel.GetStdHandle(-10 & 0xffffffff), events, len(events), c.byref(written)) or written.value != len(events):
        raise RuntimeError('own_console_input_failed')


def screen_text(kernel):
    handle, info, read = kernel.GetStdHandle(-11 & 0xffffffff), Screen(), w.DWORD()
    if not kernel.GetConsoleScreenBufferInfo(handle, c.byref(info)):
        raise RuntimeError('own_console_read_failed')
    size = info.size.x * info.size.y
    if size <= 0 or size > 4 * 1024 * 1024:
        raise RuntimeError('own_console_size_invalid')
    text = c.create_unicode_buffer(size)
    if not kernel.ReadConsoleOutputCharacterW(handle, text, size, Coord(0, 0), c.byref(read)):
        raise RuntimeError('own_console_read_failed')
    return text[:read.value]


def session_case(root, language, confirmation='RUN', label=None):
    label = label or language
    from password_audit.session import APPLICATIONS
    account = 'synthetic-console-user@example.test'
    secret = 'SYNTHETIC-PRIVATE-PASSWORD-42'
    export = root / (label + '-export.csv')
    handle = open_private(export, output=True)
    try:
        handle.write(('name,url,username,password\nWork,https://app.example.test,' + account + ',' + secret + '\n').encode())
    finally:
        handle.close()
    result = root / (label + '-result.json')
    values = [account, '', 'app.example.test', '', str(APPLICATIONS.index('chrome') + 1), str(export),
        '', '', '', '', str(result), '', confirmation]
    kernel = console_api()
    command = [sys.executable, '-I', str(Path(__file__).with_name('session.py')), '--organization-id', str(uuid4()), '--language', language]
    process = subprocess.Popen(command)  # Native inherited console; no redirection or alternate token.
    try:
        time.sleep(1)
        if process.poll() is not None:
            raise RuntimeError('assistant_exited_before_input')
        inject(kernel, '\r'.join(values) + '\r')
        code = process.wait(timeout=25)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
    text = screen_text(kernel)
    if any(value in text for value in (account, secret, str(export), str(result))):
        raise RuntimeError('hidden_console_input_leaked')
    if confirmation == 'RUN':
        value = json.loads(private_text(result, 4 * 1024 * 1024))
        if code != 0 or value['scope']['checkedEntries'] != 1 or any(value in result.read_text() for value in (account, secret)):
            raise RuntimeError('assistant_result_invalid')
    elif code != 2 or result.exists():
        raise RuntimeError('assistant_cancel_failed')
    return {'language': language, 'exitCode': code, 'hiddenInputVerified': True, 'resultCreated': result.exists()}


def main():
    if sys.platform != 'win32' or os.environ.get('SIKKERHEIT_WINDOWS_NATIVE') != '1':
        raise RuntimeError('native_windows_explicit_opt_in_required')
    root = Path(sys.argv[1]).resolve(strict=True)
    # Stage permissions are checked using the same native writer as the product.
    try:
        require_user_terminal()
        token = current_user()
        write_private_json(root / 'context.json', {'session': token.session, 'logonKind': token.logon_kind,
            'integrity': token.integrity, 'elevated': token.elevated, 'python': sys.version, 'pointerBytes': c.sizeof(c.c_void_p)})
        spec = importlib.util.spec_from_file_location('windows_native_tests', Path(__file__).with_name('tests') / 'test_windows_native.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        log = io.StringIO()
        result = unittest.TextTestRunner(stream=log, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(module))
        write_private_json(root / 'native-tests.json', {'ran': result.testsRun, 'passed': result.wasSuccessful(),
            'skipped': len(result.skipped), 'log': log.getvalue()})
        if not result.wasSuccessful() or result.skipped:
            raise RuntimeError('native_acl_tests_failed')
        cases = [session_case(root, language) for language in ('nb', 'nn', 'en')]
        cases.append(session_case(root, 'en', 'CANCEL', 'cancel'))
        cases.append(session_case(root, 'en', '\x03', 'interrupt'))
        write_private_json(root / 'qualification.json', {'passed': True, 'nativeTests': result.testsRun, 'consoleCases': cases})
        return 0
    except Exception as error:
        # No paths, input values or exception repr in the public conclusion.
        import traceback
        (root / 'failed.txt').write_text(type(error).__name__ + ':' + str(error) if isinstance(error, (RuntimeError, AuditInputError)) else type(error).__name__)
        (root / 'debug.json').write_text(json.dumps([{'file': Path(item.filename).name, 'line': item.lineno, 'function': item.name} for item in traceback.extract_tb(error.__traceback__)]))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
