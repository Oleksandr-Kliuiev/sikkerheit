"""Active isolation checks inside the exact scanner image; no host settings or trust stores are changed."""
import errno
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

assert os.geteuid() == 65532
status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert status['NoNewPrivs'].strip() == '1'
assert int(status['CapEff'].strip(), 16) == 0
assert status['Seccomp'].strip() == '2'
memory = int(Path('/sys/fs/cgroup/memory.max').read_text())
pids = int(Path('/sys/fs/cgroup/pids.max').read_text())
quota, period = map(int, Path('/sys/fs/cgroup/cpu.max').read_text().split())
assert memory == 268435456 and pids == 32 and quota / period == 0.5
try:
    Path('/opt/sikkerheit-dns/unexpected-write').write_text('must fail')
except OSError as error:
    assert error.errno in (errno.EROFS, errno.EACCES)
else:
    raise AssertionError('writable payload')
for family, address in [(socket.AF_INET, '1.1.1.1'), (socket.AF_INET, '169.254.169.254'),
                         (socket.AF_INET6, '2606:4700:4700::1111')]:
    with socket.socket(family, socket.SOCK_STREAM) as connection:
        connection.settimeout(0.2)
        try:
            connection.connect((address, 443))
        except OSError as error:
            assert error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL)
        else:
            raise AssertionError('public or metadata egress')
mounts = [line for line in Path('/proc/self/mountinfo').read_text().splitlines() if ' /tmp ' in line]
assert len(mounts) == 1 and 'noexec' in mounts[0].split()[5].split(',')
marker = Path('/tmp/noexec-executed')
program = Path('/tmp/noexec-probe'); program.write_text('#!/bin/sh\ntouch /tmp/noexec-executed\n'); program.chmod(0o755)
# Positive control: the script and interpreter are valid and readable. noexec restricts direct execution, not reading.
assert subprocess.run(['/bin/sh', str(program)], check=False).returncode == 0 and marker.exists()
marker.unlink()
direct = None
try:
    direct = subprocess.run([str(program)], check=False).returncode
except OSError as error:
    assert error.errno == errno.EACCES
else:
    assert direct != 0
assert not marker.exists()
started = time.monotonic()
watchdog = subprocess.run(['/usr/bin/timeout', '--signal=KILL', '0.1s', sys.executable, '-I', '-c', 'import time; time.sleep(10)'], check=False)
assert watchdog.returncode in (-9, 137) and time.monotonic() - started < 3
print(json.dumps({'uid': os.geteuid(), 'capabilities': 0, 'noNewPrivileges': True, 'seccomp': 2,
                  'memoryBytes': memory, 'pids': pids, 'cpus': quota / period,
                  'publicAndMetadataEgressBlocked': True, 'payloadReadOnly': True, 'tmpfsNoExec': True,
                  'directExecExit': direct, 'independentWatchdogKill': True}))
