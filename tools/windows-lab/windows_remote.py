"""Private UTF-8/stdin transport for the explicitly selected Windows SSH laboratory."""
import base64
import os
from pathlib import Path
import re
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
OPTIONS = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=15']
HOST = 'windows-tailscale'


class WindowsRemote:
    def __init__(self, work):
        self.work = Path(work).resolve(strict=True)
        if self.work.parent != ROOT / '.dev' or not self.work.name.startswith('windows-vps-v2-'):
            raise ValueError('Dedicated Windows VPS workspace required')

    def command(self, args, label, *, data=None, timeout=120):
        if not re.fullmatch(r'[a-zA-Z0-9_.-]+', label):
            raise ValueError('Invalid phase name')
        if (self.work / (label + '.stdout.private')).exists():
            label += '-' + str(time.time_ns())
        result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
        for suffix, content in [('stdout.private', result.stdout), ('stderr.private', result.stderr)]:
            path = self.work / (label + '.' + suffix)
            path.write_bytes(content)
            path.chmod(0o600)
        if result.returncode:
            raise RuntimeError('Windows phase failed: ' + label)
        return result.stdout.decode('utf-8-sig').strip()

    def ps(self, code, label, timeout=120):
        # Windows OpenSSH's cmd.exe has an 8191-character limit. Only the short bootstrap is argv.
        bootstrap = '$s=[Console]::In.ReadToEnd(); & ([scriptblock]::Create($s))'
        encoded = base64.b64encode(bootstrap.encode('utf-16le')).decode()
        prefix = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
        prefix += '[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);'
        return self.command(['ssh', *OPTIONS, HOST,
            'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + encoded],
            label, data=(prefix + code).encode('utf-8'), timeout=timeout)

    def upload(self, source, remote, label):
        if not re.fullmatch(r'C:/ProgramData/SikkerheitLabAccess/vps-v2-[a-f0-9]{32}/[a-zA-Z0-9_.-]+', remote):
            raise ValueError('Owned upload destination required')
        return self.command(['scp', *OPTIONS, str(source), HOST + ':' + remote], label, timeout=180)


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--script', type=Path, required=True)
    parser.add_argument('--label', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    print(WindowsRemote(args.work).ps(args.script.read_text(), args.label))


if __name__ == '__main__':
    main()
