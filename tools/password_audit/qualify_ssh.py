"""Verify Linux x64 through an existing, host-key-checked ordinary-user SSH login."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from uuid import uuid4

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.qualify_linux import freeze_sources
from password_audit.session import APPLICATIONS, MESSAGES
from password_audit.ssh_probe import ACCOUNT, CASES, SECRET, SHORT

BOOTSTRAP = '''import hashlib, io, json, os, platform, re, sys, tarfile
from pathlib import Path, PurePosixPath
identifier = sys.argv[1]
if not re.fullmatch(r'[0-9a-f]{32}', identifier) or platform.system() != 'Linux' or platform.machine() != 'x86_64' or os.getuid() <= 0 or os.getresuid() != (os.getuid(),)*3:
    raise SystemExit('ordinary_linux_x64_user_required')
root = Path.home() / ('.sikkerheit-password-x64-' + identifier)
os.umask(0o077)
root.mkdir(mode=0o700)
with (root/'owner.json').open('x') as stream:
    json.dump({'identifier':identifier,'uid':os.getuid()},stream)
payload=sys.stdin.buffer.read(4*1024*1024+1)
if len(payload)>4*1024*1024: raise SystemExit('archive_limit')
seen=set(); total=0; actual={}
with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as archive:
    for member in archive:
        name=PurePosixPath(member.name)
        if len(seen)>=128 or name.is_absolute() or '..' in name.parts or str(name)!=member.name or member.name in seen or not member.isfile() or not 0<=member.size<=512*1024:
            raise SystemExit('unsafe_archive')
        if member.name!='source-manifest.json' and not member.name.startswith('code/tools/password_audit/'):
            raise SystemExit('foreign_archive_path')
        seen.add(member.name); total+=member.size
        if total>2*1024*1024: raise SystemExit('archive_limit')
        target=root.joinpath(*name.parts)
        target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        data=archive.extractfile(member).read()
        if len(data)!=member.size: raise SystemExit('archive_size_mismatch')
        descriptor=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
        with os.fdopen(descriptor,'wb') as output: output.write(data)
        if member.name!='source-manifest.json': actual[member.name[len('code/tools/password_audit/'):]]=hashlib.sha256(data).hexdigest()
manifest=json.loads((root/'source-manifest.json').read_text())
if manifest!={'sourceSha256':actual}: raise SystemExit('source_hash_mismatch')
print(json.dumps({'stage':str(root),'uid':os.getuid(),'files':len(actual)}))
'''

CLEANUP = '''import json, os, re, shutil, signal, stat, sys, time
from pathlib import Path
identifier=sys.argv[1]
if not re.fullmatch(r'[0-9a-f]{32}',identifier) or os.getuid()<=0: raise SystemExit('invalid_cleanup')
root=Path.home()/('.sikkerheit-password-x64-'+identifier)
if not os.path.lexists(root): print(json.dumps({'stageAbsent':True,'ownedProcessesStopped':0})); raise SystemExit(0)
info=root.lstat()
if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700: raise SystemExit('unsafe_cleanup_stage')
marker=root/'owner.json'; metadata=marker.lstat()
if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid!=os.getuid() or metadata.st_nlink!=1 or stat.S_IMODE(metadata.st_mode)!=0o600:
    raise SystemExit('unsafe_cleanup_marker')
if json.loads(marker.read_text())!={'identifier':identifier,'uid':os.getuid()}: raise SystemExit('foreign_cleanup_marker')
if not shutil.rmtree.avoids_symlink_attacks: raise SystemExit('safe_cleanup_unavailable')
stopped=0
def same_process(pid, started):
    try:
        tail=Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')',1)[1].split()
        return tail[0]!='Z' and tail[19]==started
    except FileNotFoundError: return False
for path in (root/'evidence').glob('*-context.json'):
    snapshot=json.loads(path.read_text()); pid=snapshot['pid']; started=snapshot['identity']['startTimeTicks']
    if type(pid) is not int or pid<=0 or not started.isdecimal(): raise SystemExit('invalid_owned_process')
    if not same_process(pid,started): continue
    status=Path('/proc/'+str(pid)+'/status').read_text()
    owner=next(line for line in status.splitlines() if line.startswith('Uid:')).split()[1]
    command=Path('/proc/'+str(pid)+'/cmdline').read_bytes()
    if int(owner)!=os.getuid() or str(root).encode() not in command: raise SystemExit('foreign_process_refused')
    os.kill(pid,signal.SIGTERM)
    for _ in range(20):
        if not same_process(pid,started): break
        time.sleep(0.05)
    if same_process(pid,started): os.kill(pid,signal.SIGKILL)
    stopped+=1
shutil.rmtree(root)
print(json.dumps({'stageAbsent':not root.exists(),'ownedProcessesStopped':stopped}))
'''


def ssh_prefix(host):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', host):
        raise ValueError('saved_ssh_alias_required')
    return ['ssh', '-a', '-x', '-e', 'none', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'UpdateHostKeys=no', '-o', 'AddKeysToAgent=no',
        '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no', '-o', 'ClearAllForwardings=yes',
        '-o', 'PermitLocalCommand=no', '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
        '-o', 'ConnectTimeout=8', '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2']


def remote(prefix, host, arguments, *, data=None, timeout=45):
    command = shlex.join(str(value) for value in arguments)
    result = subprocess.run([*prefix, '-T', host, command], input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('owned_ssh_operation_failed')
    return result.stdout


def archive_sources(source, hashes):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:gz') as archive:
        for relative in sorted(hashes):
            archive.add(source / relative, arcname='code/tools/password_audit/' + relative, recursive=False)
        data = json.dumps({'sourceSha256': hashes}).encode()
        member = tarfile.TarInfo('source-manifest.json')
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


def answers(name, case):
    text = MESSAGES[case['language']]
    if name == 'interrupt':
        return [(text['account'].format(number=1), b'\x03')]
    if name in ('background', 'no-tty'):
        return []
    rows = [('account', {'number': 1}, ACCOUNT), ('account', {'number': 2}, ''),
        ('service', {'number': 1}, 'app.example.test'), ('service', {'number': 2}, 'mail.example.test'),
        ('service', {'number': 3}, ''), ('application_choice', {'number': 1}, '1'), ('export_path', {}, case['first']),
        ('more', {}, 'y'), ('application_choice', {'number': 2}, str(APPLICATIONS.index('firefox') + 1)),
        ('export_path', {}, case['second']), ('more', {}, 'n'), ('minimum', {}, ''),
        ('blocklist_path', {}, case['blocklist']), ('corpus_path', {}, case['corpus']),
        ('result_path', {}, case['result']), ('scope_path', {}, case['scope']), ('confirm', {}, 'no' if name == 'cancel' else 'RUN')]
    return [(text[key].format(**values), (value + '\n').encode()) for key, values, value in rows]


def ssh_case(prefix, host, command, name, case, stage):
    tty = '-T' if name == 'no-tty' else '-tt'
    process = subprocess.Popen([*prefix, tty, host, shlex.join(str(value) for value in command)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    transcript = bytearray()
    deadline = time.monotonic() + 45
    offset = 0

    def read():
        if time.monotonic() >= deadline:
            raise TimeoutError('synthetic_ssh_case_timeout')
        if not select.select([process.stdout], [], [], 0.1)[0]:
            return True
        value = os.read(process.stdout.fileno(), 65536)
        transcript.extend(value)
        if len(transcript) > 1024 * 1024:
            raise ValueError('ssh_transcript_limit')
        return bool(value)

    try:
        for prompt, value in answers(name, case):
            target = prompt.encode()
            while target not in transcript[offset:]:
                if not read():
                    raise RuntimeError('ssh_case_ended_before_expected_prompt')
            offset = transcript.index(target, offset) + len(target)
            process.stdin.write(value)
            process.stdin.flush()
        while read():
            pass
        status = process.wait(timeout=3)
        text = transcript.decode('utf-8', errors='replace')
        expected = 0 if name.startswith('success-') else 2 if name in ('cancel', 'interrupt') else 1
        if status != expected:
            raise RuntimeError('unexpected_ssh_case_exit')
        for canary in (ACCOUNT, SECRET, SHORT, stage, case['first'], case['result'],
                hashlib.sha1(SECRET.encode(), usedforsecurity=False).hexdigest()):
            if canary in text:
                raise RuntimeError('private_input_echoed_by_ssh_case')
        message = 'saved' if expected == 0 else 'cancelled' if expected == 2 else (
            'error.extended_input_acl_not_allowed' if name in ('input-acl', 'output-acl') else
            'error.linux_user_session_required' if name == 'background' else
            'error.private_terminal_required' if name == 'no-tty' else 'error.local_processing_failed')
        if MESSAGES[case['language']][message] not in text:
            raise RuntimeError('expected_ssh_receipt_missing')
        return text, {'name': name, 'sshTtyRequested': tty == '-tt', 'exitCode': status, 'expectedExitCode': expected,
            'receiptVerified': True, 'privateInputEchoed': False}
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        for stream in (process.stdin, process.stdout):
            stream.close()


def download(prefix, host, stage, destination):
    program = '''import io,tarfile,sys
from pathlib import Path
root=Path(sys.argv[1]); output=io.BytesIO()
with tarfile.open(fileobj=output,mode='w:gz') as archive:
    for directory in ('evidence','cases'):
        for path in (root/directory).rglob('*.json'):
            if path.is_file() and not path.is_symlink(): archive.add(path,arcname=str(path.relative_to(root)),recursive=False)
sys.stdout.buffer.write(output.getvalue())
'''
    data = remote(prefix, host, ['/usr/bin/python3', '-B', '-I', '-c', program, stage])
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        total = 0
        for member in archive:
            name = Path(member.name)
            if name.is_absolute() or '..' in name.parts or name.parts[0] not in ('evidence', 'cases') or not member.isfile():
                raise ValueError('unsafe_proof_archive')
            total += member.size
            if total > 4 * 1024 * 1024:
                raise ValueError('proof_archive_limit')
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as stream:
                stream.write(archive.extractfile(member).read())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True, help='Existing SSH alias, with an already trusted host key and ordinary user')
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    prefix = ssh_prefix(args.host)
    root = Path(__file__).resolve().parents[2]
    work = args.work.resolve()
    if not args.work.is_absolute() or not work.is_relative_to(root / '.dev'):
        raise ValueError('new_workspace_dev_directory_required')
    work.mkdir(mode=0o700)
    source, hashes = freeze_sources(root, work)
    payload = archive_sources(source, hashes)
    identifier = uuid4().hex
    (work / 'recovery.json').write_text(json.dumps({'host': args.host, 'identifier': identifier}) + '\n')
    created = False
    results = []
    cleanup = None
    try:
        created = True  # Unknown bootstrap outcome is cleaned only by the matching private owner marker.
        metadata = json.loads(remote(prefix, args.host, ['/usr/bin/python3', '-B', '-I', '-c', BOOTSTRAP, identifier], data=payload))
        stage = metadata['stage']
        if not isinstance(stage, str) or not stage.endswith('/.sikkerheit-password-x64-' + identifier) or metadata['uid'] <= 0:
            raise ValueError('unexpected_remote_stage')
        (work / 'stage.json').write_text(json.dumps(metadata, indent=2) + '\n')
        probe = [ '/usr/bin/python3', '-B', '-I', stage + '/code/tools/password_audit/ssh_probe.py',
            '--stage', stage, '--identifier', identifier]
        plan = json.loads(remote(prefix, args.host, [*probe, 'prepare']))
        (work / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
        test_command = ['env', 'TMPDIR=' + stage + '/work', 'SIKKERHEIT_SESSION_PROOF_ROOT=' + stage + '/evidence',
            '/usr/bin/python3', '-B', '-I', '-m', 'unittest', 'discover', '-s', stage + '/code/tools/password_audit/tests', '-v']
        run = subprocess.run([*prefix, '-T', args.host, shlex.join(test_command)], capture_output=True, text=True, timeout=60)
        (work / 'native-tests.log').write_text(run.stdout + run.stderr)
        if run.returncode or not re.search(r'^OK(?: \(skipped=\d+\))?$', run.stderr, re.MULTILINE):
            raise RuntimeError('native_x64_tests_failed')
        print(json.dumps({'phase': 'native-x64-suite', 'status': 'passed'}), flush=True)
        for name in CASES:
            text, result = ssh_case(prefix, args.host, [*probe, 'launch', '--case', name], name, plan['cases'][name], stage)
            (work / (name + '.txt')).write_text(text)
            results.append(result)
            print(json.dumps(result), flush=True)
        verified = json.loads(remote(prefix, args.host, [*probe, 'verify']))
        download(prefix, args.host, stage, work / 'remote')
        current = {name: hashlib.sha256((root / 'tools/password_audit' / name).read_bytes()).hexdigest() for name in hashes}
        if current != hashes:
            raise ValueError('source_changed_during_qualification')
        for name, snapshot in ((path.stem.removesuffix('-context'), json.loads(path.read_text()))
                for path in (work / 'remote/evidence').glob('*-context.json')):
            positive = name not in ('background', 'no-tty')
            if snapshot['guardAccepted'] != positive or not snapshot['sshConnectionPresent'] or snapshot['uid'] != metadata['uid']:
                raise RuntimeError('unexpected_real_ssh_session_context')
        summary = {'status': 'passed', 'hostAlias': args.host, 'sourceSha256': hashes, 'cases': results, 'remoteVerification': verified,
            'scope': 'real_ssh_x86_64_ordinary_user_synthetic_exports_only'}
        (work / 'qualification.json').write_text(json.dumps(summary, indent=2) + '\n')
    finally:
        if created:
            cleanup = json.loads(remote(prefix, args.host, ['/usr/bin/python3', '-B', '-I', '-c', CLEANUP, identifier]))
            (work / 'cleanup.json').write_text(json.dumps(cleanup, indent=2) + '\n')
    if not cleanup or cleanup.get('stageAbsent') is not True:
        raise RuntimeError('owned_stage_cleanup_not_confirmed')
    print(json.dumps({'status': 'passed', 'sshCases': len(results), 'stageRemoved': True}), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        print('password_ssh_qualification_failed; inspect owned private QA artifacts', file=sys.stderr)
        raise SystemExit(1) from None
