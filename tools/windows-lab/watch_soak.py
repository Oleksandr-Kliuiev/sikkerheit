#!/usr/bin/env python3
"""Local coordinator: wait for real elapsed VM evidence, replay, verify, then clean only the owned lab."""
import argparse
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_soak import verify
from verify_soak_replay import verify as verify_replay

REPO = Path(__file__).resolve().parents[2]


class Coordinator:
    def __init__(self, root, windows_root):
        self.root = root.resolve()
        if not self.root.is_relative_to(REPO/'.dev') or not (self.root/'control.json').is_file():
            raise ValueError('Owned workspace under .dev required')
        if not re.fullmatch(r'C:\\ProgramData\\SikkerheitLabAccess\\soak-[a-z0-9-]+', windows_root):
            raise ValueError('Protected Windows lab root required')
        self.windows = windows_root
        self.config = REPO/'.dev/fusion-lab/access/ssh_config'
        self.results = self.root/'results-final'
        self.results.mkdir(exist_ok=True)
        self.backend = None
        self.finishing = False

    def command(self, arguments, timeout=900):
        return subprocess.run(arguments, cwd=REPO, check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout).stdout

    def ssh(self, arguments):
        return self.command(['ssh', '-F', str(self.config), 'sikkerheit-lab', *arguments])

    def pull(self, relative, destination):
        if not re.fullmatch(r'[A-Za-z0-9_.\\-]+', relative) or '..' in relative:
            raise ValueError('Invalid evidence path')
        # Modern scp uses SFTP: the Windows server expects forward slashes, not cmd.exe paths.
        remote = self.windows.replace('\\', '/') + '/' + relative.replace('\\', '/')
        self.command(['scp', '-F', str(self.config), 'sikkerheit-lab:'+remote,
                      str(destination)])

    def state(self, status, **values):
        value = dict(status=status, utc=datetime.now(timezone.utc).isoformat(), **values)
        temporary = self.root/'coordinator-status.tmp'
        temporary.write_text(json.dumps(value, indent=2)+'\n')
        temporary.replace(self.root/'coordinator-status.json')
        print(json.dumps(value), flush=True)

    def scenario(self, name):
        output = self.ssh(['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                           '-File', self.windows+'\\Run-ExtendedScenario.ps1', '-LabRoot', self.windows,
                           '-Scenario', name])
        parsed = json.loads(output)
        folder = parsed['directory']
        if not folder.startswith(self.windows+'\\') or not parsed['result']['passed']:
            raise ValueError('Scenario failed or evidence ownership mismatch')
        self.pull(folder[len(self.windows)+1:]+'\\result.json', self.results/(name+'.json'))
        return parsed['result']

    def start_backend(self):
        # A previous lab server must be stopped before dispatch. Never reuse/terminate an unrelated listener.
        try:
            connection = socket.create_connection(('127.0.0.1', 55444), timeout=2)
        except OSError:
            pass
        else:
            connection.close()
            raise ValueError('Port 55444 occupied; preserve the lab for inspection')
        state = json.loads((self.root/'control.json').read_text())
        log = (self.root/'coordinator-backend.log').open('a')
        self.backend = subprocess.Popen([sys.executable, str(REPO/'tools/windows-lab/local_backend.py'),
                                         'serve', '--root', str(self.root), '--database', state['database']],
                                        cwd=REPO, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        log.close()
        deadline = time.monotonic()+120
        while time.monotonic() < deadline:
            if self.backend.poll() is not None:
                raise ValueError('Isolated backend failed to start')
            try:
                with urllib.request.urlopen('http://127.0.0.1:55444/health', timeout=2) as response:
                    if response.status == 200:
                        return
            except OSError:
                time.sleep(2)
        raise TimeoutError('Isolated backend readiness timed out')

    def tick(self):
        exists = self.ssh(['powershell', '-NoProfile', '-NonInteractive', '-Command',
                           '"Test-Path '+self.windows+'\\run-01\\elapsed.json"']).strip()
        if exists != 'True':
            # A permanent gap cannot be repaired by waiting until day seven. Preserve all evidence and fail early.
            for name in ('plan.json', 'samples.jsonl'):
                self.pull('run-01\\'+name, self.results/name)
            try:
                plan = json.loads((self.results/'plan.json').read_text(encoding='utf-8-sig'))
                lines = (self.results/'samples.jsonl').read_text(encoding='utf-8-sig').splitlines()
                result = verify(plan, lines)
            except json.JSONDecodeError:
                # The observer may be appending its last line during SCP. Never classify a torn copy as corruption.
                self.state('waiting_for_stable_observation_copy')
                return False
            permanent = {'Broken evidence hash chain', 'Invalid seven-day profile', 'Missing initial observation',
                         'Observation gap or clock reversal', 'Wall clock and monotonic clock disagree',
                         'Device identity or DPAPI changed', 'Agent binary changed', 'Buffered batch changed',
                         'Sequence decreased', 'Unacknowledged batch disappeared before retention expiry'}
            if permanent.intersection(result['errors']):
                (self.results/'verification.json').write_text(json.dumps(result, indent=2)+'\n')
                raise ValueError('Seven-day evidence permanently invalid; preserve this run and start a new observation window')
            self.state('waiting_for_seven_real_days')
            return False
        for name in ('plan.json', 'samples.jsonl', 'elapsed.json'):
            self.pull('run-01\\'+name, self.results/name)
        plan = json.loads((self.results/'plan.json').read_text(encoding='utf-8-sig'))
        lines = (self.results/'samples.jsonl').read_text(encoding='utf-8-sig').splitlines()
        result = verify(plan, lines)
        (self.results/'verification.json').write_text(json.dumps(result, indent=2)+'\n')
        if not result['passed']:
            raise ValueError('Seven-day evidence did not pass: '+', '.join(result['errors']))
        # Freeze offline evidence before touching transport or check-in backoff.
        self.finishing = True
        self.state('offline_passed_replaying')
        self.start_backend()
        self.scenario('Direct')
        deadline = time.monotonic()+600
        while True:
            after = self.scenario('Inspect')
            if after['snapshot']['state']['state'] == 'Active' and not after['snapshot']['batches']:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError('Queue did not drain')
            time.sleep(30)
        (self.results/'after-replay.json').write_text(json.dumps(after, indent=2)+'\n')
        self.command([sys.executable, 'tools/windows-lab/local_backend.py', 'receipts', '--root', str(self.root)])
        receipts = json.loads((self.root/'server-receipts.json').read_text())
        (self.results/'server-receipts.json').write_text(json.dumps(receipts, indent=2)+'\n')
        replay = verify_replay(lines, receipts, after)
        (self.results/'replay-verification.json').write_text(json.dumps(replay, indent=2)+'\n')
        self.ssh(['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
                  self.windows+'\\Stop-Soak.ps1', '-Directory', self.windows+'\\run-01'])
        self.command([sys.executable, 'tools/windows-lab/local_backend.py', 'revoke', '--root', str(self.root)])
        self.scenario('Cleanup')
        self.scenario('FinalState')
        for key in (self.root/'tls').glob('*.key'):
            key.unlink()
        self.state('complete_lab_only', offline=result, replay=replay,
                   residual='Signing, native x64, physical hardware and full SP04/SP05 remain separate')
        return True

    def stop_backend(self):
        if self.backend is not None and self.backend.poll() is None:
            os.killpg(self.backend.pid, signal.SIGTERM)
            self.backend.wait(timeout=30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--windows-root', required=True)
    parser.add_argument('--once', action='store_true', help='Check once; pending is successful, no clock acceleration')
    args = parser.parse_args()
    coordinator = Coordinator(args.root, args.windows_root)
    deadline = datetime.now(timezone.utc)+timedelta(days=9)
    try:
        while True:
            try:
                if coordinator.tick() or args.once:
                    return 0
            except subprocess.SubprocessError as error:
                if coordinator.finishing:
                    raise
                # Connectivity loss is recorded; it never fabricates observations or shortens the test.
                coordinator.state('waiting_vm_connection', error=type(error).__name__)
                if args.once:
                    return 1
            if datetime.now(timezone.utc) > deadline:
                raise TimeoutError('Nine-day coordinator limit reached; evidence preserved')
            time.sleep(300)
    except Exception as error:
        coordinator.state('failed_evidence_preserved', error=type(error).__name__, detail=str(error))
        return 1
    finally:
        coordinator.stop_backend()


if __name__ == '__main__':
    raise SystemExit(main())
