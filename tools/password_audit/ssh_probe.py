"""Owned synthetic qualification on an existing Linux x64 SSH account. No sudo or service changes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import stat
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.linux_session import _process_status, _terminal_session
from password_audit.privacy import no_extended_acl
from password_audit.session import require_user_terminal

PREFIX = '.sikkerheit-password-x64-'
ACCOUNT = 'SYNTHETIC-SSH-ACCOUNT-CANARY@example.test'
SECRET = 'SYNTHETIC-SSH-PASSWORD-CANARY-ONLY'
SHORT = 'Short-SSH'
ORGANIZATION = '00000000-0000-4000-8000-000000000001'
CASES = ('success-en', 'success-nb', 'success-nn', 'cancel', 'interrupt', 'input-acl', 'output-acl',
    'existing-output', 'background', 'no-tty')


def owned_stage(path, identifier):
    if not re.fullmatch(r'[0-9a-f]{32}', identifier):
        raise ValueError('invalid_qualification_identifier')
    root = Path(path)
    if not root.is_absolute() or root.parent != Path.home() or root.name != PREFIX + identifier:
        raise ValueError('foreign_stage_refused')
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe_stage')
    marker = root / 'owner.json'
    info = marker.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError('unsafe_stage_marker')
    value = json.loads(marker.read_text())
    if value != {'identifier': identifier, 'uid': os.getuid()}:
        raise ValueError('foreign_stage_marker')
    return root


def write_new(path, value, json_data=False):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        if json_data:
            json.dump(value, stream, indent=2)
            stream.write('\n')
        else:
            stream.write(value)


def baseline():
    hashes = {}
    for name in ('/etc/passwd', '/etc/group', '/etc/ssh/sshd_config'):
        try:
            hashes[name] = hashlib.sha256(Path(name).read_bytes()).hexdigest()
        except OSError:
            hashes[name] = None
    return {'system': platform.system(), 'machine': platform.machine(), 'python': platform.python_version(),
        'os': platform.freedesktop_os_release().get('PRETTY_NAME'), 'uid': os.getuid(), 'gid': os.getgid(),
        'uids': list(os.getresuid()), 'gids': list(os.getresgid()), 'configurationSha256': hashes,
        'bootSha256': hashlib.sha256(Path('/proc/sys/kernel/random/boot_id').read_bytes()).hexdigest(),
        'agentInstalled': Path('/opt/sikkerheit/agent').exists(), 'agentDataExists': Path('/var/lib/sikkerheit-agent').exists()}


def acl(directory=False):
    entries = [(1, 7 if directory else 6, 0xFFFFFFFF), (2, 4, os.getuid() + 1),
        (4, 0, 0xFFFFFFFF), (16, 0, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF)]
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *row) for row in entries)


def prepare_files(root):
    current = baseline()
    if current['system'] != 'Linux' or current['machine'] != 'x86_64' or current['uid'] <= 0 \
            or current['uids'] != [current['uid']] * 3 or current['gids'] != [current['gid']] * 3:
        raise ValueError('ordinary_linux_x64_user_required')
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        no_extended_acl(descriptor)
    finally:
        os.close(descriptor)
    fixtures = root / 'fixtures'
    fixtures.mkdir(mode=0o700)
    for directory in ('evidence', 'work', 'cases'):
        (root / directory).mkdir(mode=0o700)
    first = f'url,username,password\nhttps://app.example.test,{ACCOUNT},{SECRET}\nhttps://app.example.test,{ACCOUNT},{SHORT}\n'
    second = f'url,username,password\nhttps://mail.example.test,{ACCOUNT},{SECRET}\n'
    for name, text in [('one.csv', first), ('two.csv', second), ('masked.csv', first),
        ('blocklist.txt', SHORT + '\n'), ('corpus.txt', hashlib.sha1(SECRET.encode(), usedforsecurity=False).hexdigest() + ':1\n')]:
        write_new(fixtures / name, text)
    os.setxattr(fixtures / 'masked.csv', 'system.posix_acl_access', acl())
    cases = {}
    for name in CASES:
        directory = root / 'cases' / name
        directory.mkdir(mode=0o700)
        if name == 'output-acl':
            os.setxattr(directory, 'system.posix_acl_default', acl(directory=True))
        case = {'language': name[-2:] if name.startswith('success-') else 'en',
            'first': str(fixtures / ('masked.csv' if name == 'input-acl' else 'one.csv')),
            'second': str(fixtures / 'two.csv'), 'result': str(directory / 'result.json'),
            'scope': str(directory / 'scope.json') if name == 'success-en' else '',
            'blocklist': str(fixtures / 'blocklist.txt') if name == 'success-en' else '',
            'corpus': str(fixtures / 'corpus.txt') if name == 'success-en' else ''}
        if name == 'cancel':
            case.update(first=str(fixtures / 'never-open-one.csv'), second=str(fixtures / 'never-open-two.csv'))
        if name == 'existing-output':
            write_new(Path(case['result']), 'PRESERVE-SYNTHETIC-EXISTING-OUTPUT\n')
        cases[name] = case
    manifest = {'baseline': baseline(), 'fixtures': {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in fixtures.iterdir()}, 'cases': cases}
    write_new(root / 'plan.json', manifest, True)
    return manifest


def process_identity(pid):
    try:
        tail = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        return {'state': tail[0], 'startTimeTicks': tail[19]}
    except (OSError, IndexError):
        return None


def context():
    uid, gid, capabilities = _process_status()
    descriptors = []
    for descriptor in (0, 1, 2):
        info = os.fstat(descriptor)
        terminal = os.isatty(descriptor)
        try:
            session = _terminal_session(descriptor)
            foreground = os.tcgetpgrp(descriptor)
        except ValueError:
            session, foreground = None, None
        descriptors.append({'tty': terminal, 'owner': info.st_uid, 'mode': oct(stat.S_IMODE(info.st_mode)),
            'sid': session, 'foregroundGroup': foreground, 'device': info.st_rdev})
    try:
        require_user_terminal()
        accepted, code = True, None
    except ValueError as error:
        accepted, code = False, str(error)
    try:
        audit_uid = Path('/proc/self/loginuid').read_text().strip()
    except OSError:
        audit_uid = None
    return {'pid': os.getpid(), 'identity': process_identity(os.getpid()), 'uid': os.getuid(), 'gid': os.getgid(),
        'uids': uid, 'gids': gid, 'capabilities': capabilities, 'sid': os.getsid(0), 'group': os.getpgrp(),
        'descriptors': descriptors, 'sshConnectionPresent': bool(os.environ.get('SSH_CONNECTION')),
        'sshTtyPresent': bool(os.environ.get('SSH_TTY')), 'auditLoginUid': audit_uid,
        'guardAccepted': accepted, 'guardCode': code}


def launch(root, name):
    if name not in CASES:
        raise ValueError('unknown_case')
    case = json.loads((root / 'plan.json').read_text())['cases'][name]
    signal.alarm(60)  # Bound only this synthetic lab process, not the production assistant.
    if name == 'background':
        child = os.fork()
        if child:
            try:
                _, status = os.waitpid(child, 0)
                return os.waitstatus_to_exitcode(status)
            finally:
                signal.alarm(0)
        os.setpgid(0, 0)
        signal.alarm(60)
    write_new(root / 'evidence' / (name + '-context.json'), context(), True)
    launcher = root / 'code/tools/password_audit/run-linux.sh'
    os.execv('/bin/sh', ['sh', str(launcher), '--organization-id', ORGANIZATION, '--language', case['language']])


def verify(root):
    plan = json.loads((root / 'plan.json').read_text())
    after = baseline()
    if after != plan['baseline']:
        raise ValueError('host_baseline_changed')
    for name, digest in plan['fixtures'].items():
        if hashlib.sha256((root / 'fixtures' / name).read_bytes()).hexdigest() != digest:
            raise ValueError('synthetic_input_changed')
    manifest = json.loads((root / 'source-manifest.json').read_text())['sourceSha256']
    for relative, digest in manifest.items():
        if hashlib.sha256((root / 'code/tools/password_audit' / relative).read_bytes()).hexdigest() != digest:
            raise ValueError('frozen_source_changed')
    cases = {}
    for name, case in plan['cases'].items():
        path = Path(case['result'])
        snapshot = json.loads((root / 'evidence' / (name + '-context.json')).read_text())
        identity = process_identity(snapshot['pid'])
        if identity and identity['state'] != 'Z' and identity['startTimeTicks'] == snapshot['identity']['startTimeTicks']:
            raise ValueError('owned_process_still_running')
        if name.startswith('success-'):
            result = json.loads(path.read_text())
            expected = {'policyFlaggedEntries': 1, 'reusedEntries': 2, 'exposedEntries': 2 if name == 'success-en' else None}
            if result['summary'] != expected or result['scope']['checkedEntries'] != 3:
                raise ValueError('unexpected_native_result')
            cases[name] = {'summary': result['summary'], 'owner': path.stat().st_uid, 'mode': oct(path.stat().st_mode & 0o777)}
            if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o777 != 0o600:
                raise ValueError('unsafe_result_permissions')
            if case['scope']:
                scope = Path(case['scope'])
                if scope.stat().st_mode & 0o777 != 0o600 or json.loads(scope.read_text())['accounts'] != [ACCOUNT]:
                    raise ValueError('unexpected_private_scope')
        elif name == 'existing-output':
            if path.read_text() != 'PRESERVE-SYNTHETIC-EXISTING-OUTPUT\n':
                raise ValueError('existing_output_changed')
            cases[name] = {'existingOutputPreserved': True}
        else:
            if path.exists():
                raise ValueError('unexpected_output_after_refusal')
            cases[name] = {'outputAbsent': True}
    result = {'baselinePreserved': True, 'fixtureShaPreserved': True, 'sourceShaPreserved': True, 'cases': cases,
        'ownedCaseProcessesExited': True, 'profile': after}
    write_new(root / 'evidence' / 'verified.json', result, True)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--stage', required=True)
    parser.add_argument('--identifier', required=True)
    parser.add_argument('action', choices=('prepare', 'launch', 'verify'))
    parser.add_argument('--case', choices=CASES)
    args = parser.parse_args()
    root = owned_stage(args.stage, args.identifier)
    if args.action == 'prepare':
        result = prepare_files(root)
    elif args.action == 'launch':
        return launch(root, args.case)
    else:
        result = verify(root)
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError):
        print('ssh_password_qualification_failed', file=sys.stderr)
        raise SystemExit(1) from None
