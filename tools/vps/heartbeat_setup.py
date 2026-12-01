"""Store the healthchecks.io ping URLs on the VPS and send one test ping from there.

Run on the Mac: the URLs are typed into a hidden prompt, nothing goes through chat or the shell history.
The file is read by pilot_common.heartbeat after each backup and each health check. See docs/dev/vps-permanent-operation.md.
"""
import getpass
import json
from pathlib import Path
import shlex
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pilot_common import HEARTBEAT_FILE, HEARTBEAT_URL

ROOT = '/srv/sikkerheit-test'
SSH = ('ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', 'vardahei-vps')
CHECKS = (('backup', 'Ping URL for the backup check', True), ('watch', 'Ping URL for the server health check', True),
          ('notice', 'Ping URL for the reminders check (Enter to skip)', False))

# Runs on the VPS: replaces the file atomically with mode 0600, then pings from the place that will really ping.
REMOTE = r'''
import json, os, pathlib, sys, tempfile, urllib.request
value = json.load(sys.stdin)
target = pathlib.Path(value.pop('__target'))
fd, name = tempfile.mkstemp(dir=target.parent, prefix='.heartbeat.')
with os.fdopen(fd, 'w') as out:
    json.dump(value, out, indent=2)
    out.write('\n')
os.chmod(name, 0o600)
os.replace(name, target)
result = {}
for check, url in value.items():
    request = urllib.request.Request(url, method='POST', headers={'User-Agent': 'sikkerheit-heartbeat/1'})
    with urllib.request.urlopen(request, timeout=15) as response:
        result[check] = response.status
print(json.dumps(result))
'''


def ask():
    urls = {}
    for check, prompt, required in CHECKS:
        value = getpass.getpass(prompt + ': ').strip()
        if not value and not required:
            continue
        if not HEARTBEAT_URL.fullmatch(value):
            raise ValueError('not_a_healthchecks_ping_url_' + check)
        urls[check] = value
    if len(set(urls.values())) != len(urls):
        raise ValueError('each_check_needs_its_own_url')
    return urls


def main():
    urls = ask()
    payload = {**urls, '__target': ROOT + '/' + HEARTBEAT_FILE}
    # ssh joins its arguments and hands them to the remote shell, so the program has to be quoted as one word.
    done = subprocess.run([*SSH, 'python3 -I -c ' + shlex.quote(REMOTE)], input=json.dumps(payload).encode(), capture_output=True, timeout=120)
    if done.returncode:
        raise ValueError('remote_setup_failed_' + str(done.returncode))
    print(json.dumps({'stored': sorted(urls), 'testPing': json.loads(done.stdout)}))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(json.dumps({'stopped': True, 'safeCode': str(error) if isinstance(error, ValueError) else type(error).__name__}), file=sys.stderr)
        raise SystemExit(1)
