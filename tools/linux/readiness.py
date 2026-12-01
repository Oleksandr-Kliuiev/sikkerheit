"""Read-only Linux lab inventory. This is not a registered Sikkerheit agent."""
import datetime
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

COMMANDS = {
    'storage_topology': ['lsblk', '--json', '--output', 'NAME,TYPE,FSTYPE,MOUNTPOINTS'],
    'root_mount': ['findmnt', '--json', '--target', '/', '--output', 'SOURCE,FSTYPE,OPTIONS'],
    'services': ['systemctl', 'show', 'ssh.service', 'tailscaled.service', 'unattended-upgrades.service',
                 'apt-daily-upgrade.timer', '--property=Id,LoadState,ActiveState,UnitFileState'],
    'time_synchronized': ['timedatectl', 'show', '--property=NTPSynchronized', '--value'],
    'secure_boot': ['mokutil', '--sb-state'],
    'apparmor': ['aa-status', '--json'],
    'firewall': ['ufw', 'status', 'verbose'],
    'ssh_effective': ['sshd', '-T'],
    'automatic_security_updates': ['apt-config', 'shell', 'UPDATE', 'APT::Periodic::Update-Package-Lists',
                                   'UPGRADE', 'APT::Periodic::Unattended-Upgrade'],
    'kernel_hardening': ['sysctl', 'kernel.kptr_restrict', 'kernel.dmesg_restrict', 'kernel.yama.ptrace_scope',
                         'fs.protected_hardlinks', 'fs.protected_symlinks'],
}
SSH_FIELDS = {'permitrootlogin', 'passwordauthentication', 'kbdinteractiveauthentication',
              'pubkeyauthentication', 'permitemptypasswords', 'maxauthtries', 'x11forwarding'}


def classify(returncode, stdout, stderr):
    if returncode == 0:
        return {'status': 'collected', 'value': stdout.strip()}
    text = stderr.lower()
    reason = 'permission_denied' if any(x in text for x in ('permission denied', 'must be root', 'need to be root', 'operation not permitted')) else 'command_failed'
    return {'status': 'unavailable', 'reason': reason, 'exitCode': returncode}


def collect(name, args):
    executable = shutil.which(args[0], path='/usr/sbin:/usr/bin:/sbin:/bin')
    if not executable:
        return {'status': 'unavailable', 'reason': 'tool_unavailable'}
    try:
        r = subprocess.run([executable, *args[1:]], capture_output=True, text=True, timeout=8,
                           env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
    except subprocess.TimeoutExpired:
        return {'status': 'unavailable', 'reason': 'timeout'}
    if len(r.stdout) > 512_000 or len(r.stderr) > 512_000:
        return {'status': 'unavailable', 'reason': 'output_limit'}
    result = classify(r.returncode, r.stdout, r.stderr)
    if name == 'ssh_effective' and result['status'] == 'collected':
        result['value'] = {line.split(' ', 1)[0]: line.split(' ', 1)[1]
                           for line in r.stdout.splitlines() if ' ' in line and line.split(' ', 1)[0] in SSH_FIELDS}
    return result


def main():
    os_release = {}
    for line in Path('/etc/os-release').read_text().splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            if k in {'ID', 'ID_LIKE', 'VERSION_ID', 'PRETTY_NAME'}:
                os_release[k] = v.strip('"')
    facts = {name: collect(name, command) for name, command in COMMANDS.items()}
    print(json.dumps({'scope': 'linux_readonly_readiness_not_agent', 'readOnly': True,
                      'capturedAt': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      'uid': os.geteuid(), 'architecture': platform.machine(), 'kernel': platform.release(),
                      'osRelease': os_release, 'facts': facts, 'registered': False,
                      'serviceInstalled': False, 'backendSupportedPlatform': False}, indent=2))


if __name__ == '__main__':
    main()
