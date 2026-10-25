"""Local coordinator for the explicitly authorized candidate03 precision fix."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/company-restore-fix-deploy-20261022'
PREVIOUS_DR = ROOT / '.dev/company-full-restore-20261022'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=10', 'vardahei-vps']


def private(path, data):
    with path.open('xb') as output: output.write(data)
    path.chmod(0o600)


def remote(mode, phase=None, timeout=180):
    phase = phase or mode
    if (WORK / (phase + '.stdout.private')).exists(): raise ValueError('phase_already_exists')
    code = (ROOT / 'tools/pilot/restore_fix_remote.py').read_bytes()
    result = subprocess.run([*SSH, 'python3 - ' + shlex.quote(mode)], input=code,
                            capture_output=True, timeout=timeout)
    private(WORK / (phase + '.stdout.private'), result.stdout)
    private(WORK / (phase + '.stderr.private'), result.stderr)
    if result.returncode: raise ValueError('remote_phase_failed_' + phase)
    value = json.loads(result.stdout)
    private(WORK / (phase + '.json'), json.dumps(value, indent=2).encode())
    return value


if __name__ == '__main__':
    os.umask(0o077)
    WORK.mkdir(mode=0o700, exist_ok=True)
    value = remote(sys.argv[1])
    print(json.dumps({'phase': sys.argv[1], 'app': value.get('app'), 'database': value.get('database'),
                      'containerCount': len(value.get('containers', {})), 'ready': value.get('ready')}
                     if 'app' in value else value))
