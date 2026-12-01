"""Disposable native Linux rootless lab. Never reconfigure the shared Docker daemon or enable lingering."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys

USER = 'sikkerheit-scanlab'
LAB_ID = 60050
HOME_DIRECTORY = Path('/var/lib/sikkerheit-scanlab')
STATE = Path('/var/lib/sikkerheit-scanlab-state')
MARKER = STATE / 'owner.json'


def run(*args, timeout=60, env=None):
    return subprocess.check_output(args, text=True, timeout=timeout, env=env).strip()


def neighbors():
    ids = run('docker', 'ps', '-q', '--no-trunc').split()
    if not ids:
        return []
    # Explicit fields only: never read container Env, credentials, mounts or command lines.
    template = '{"id":{{json .Id}},"image":{{json .Image}},"restartCount":{{.RestartCount}},' \
               '"startedAt":{{json .State.StartedAt}},"running":{{.State.Running}}}'
    return sorted((json.loads(row) for row in run('docker', 'inspect', '--format', template, *ids).splitlines()),
                  key=lambda row: row['id'])


def user_environment(uid):
    return {**os.environ, 'XDG_RUNTIME_DIR': f'/run/user/{uid}',
            'DBUS_SESSION_BUS_ADDRESS': f'unix:path=/run/user/{uid}/bus',
            'DOCKER_HOST': f'unix:///run/user/{uid}/docker.sock'}


def as_user(uid, *args, timeout=60):
    return run('runuser', '-u', USER, '--', *args, env=user_environment(uid), timeout=timeout)


def owned():
    if MARKER.is_symlink() or not MARKER.is_file() or MARKER.stat().st_uid != 0:
        raise ValueError('owned_lab_required')
    owner = json.loads(MARKER.read_text())
    account = pwd.getpwnam(USER)
    if owner['user'] != USER or owner['uid'] != account.pw_uid or account.pw_dir != str(HOME_DIRECTORY):
        raise ValueError('lab_identity_changed')
    return owner


def prepare(install_uidmap):
    if sys.platform != 'linux' or os.getuid() != 0 or STATE.exists() or HOME_DIRECTORY.exists():
        raise ValueError('fresh_root_linux_lab_required')
    try:
        pwd.getpwnam(USER)
    except KeyError:
        pass
    else:
        raise ValueError('existing_account_not_owned')
    # Rootful containers can use UID 1000 even without a host passwd entry.
    # Reserve an explicit unused identity instead of useradd's next low UID/GID.
    import grp
    for lookup in (pwd.getpwuid, grp.getgrgid):
        try:
            lookup(LAB_ID)
        except KeyError:
            pass
        else:
            raise ValueError('lab_numeric_identity_in_use')
    for status in Path('/proc').glob('[0-9]*/status'):
        try:
            lines = status.read_text().splitlines()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if any(str(LAB_ID) in line.split()[1:] for line in lines if line.startswith(('Uid:', 'Gid:'))):
            raise ValueError('lab_numeric_identity_in_use')
    for executable in ('docker', 'dockerd-rootless.sh', 'rootlesskit', 'systemctl', 'runuser'):
        if not shutil.which(executable):
            raise ValueError('missing_prerequisite_' + executable)
    if run('stat', '-fc', '%T', '/sys/fs/cgroup') != 'cgroup2fs':
        raise ValueError('cgroup_v2_required')
    before = neighbors()
    if not shutil.which('newuidmap') or not shutil.which('newgidmap'):
        if not install_uidmap:
            raise ValueError('uidmap_required')
        plan = run('apt-get', '--simulate', '--no-install-recommends', '--no-upgrade', 'install', 'uidmap')
        if any(line.startswith('Remv ') or line.startswith('Inst ') and line.split()[1] not in ('uidmap', 'libsubid5')
               for line in plan.splitlines()):
            raise ValueError('unexpected_package_plan')
        # No upgrades, no recommended packages, and no automatic restart of neighboring services.
        run('apt-get', '--no-install-recommends', '--no-upgrade', '-y', 'install', 'uidmap', timeout=180,
            env={**os.environ, 'NEEDRESTART_MODE': 'l', 'DEBIAN_FRONTEND': 'noninteractive'})
    STATE.mkdir(mode=0o700)
    (STATE / 'neighbors-before.json').write_text(json.dumps(before, indent=2) + '\n')
    run('groupadd', '--gid', str(LAB_ID), USER)
    run('useradd', '--uid', str(LAB_ID), '--gid', str(LAB_ID), '--create-home', '--home-dir', str(HOME_DIRECTORY), '--shell', '/usr/sbin/nologin',
        '--comment', 'Sikkerheit disposable scanner qualification', USER)
    account = pwd.getpwnam(USER)
    uid = account.pw_uid
    owner = {'schemaVersion': 'sikkerheit-native-lab-v1', 'user': USER, 'uid': uid,
             'bootstrapSha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    MARKER.write_text(json.dumps(owner, indent=2) + '\n')
    HOME_DIRECTORY.chmod(0o700)
    return finish()


def finish(expected_neighbors=None):
    owner = owned()
    uid = owner['uid']
    if uid != LAB_ID:
        raise ValueError('reserved_lab_identity_required')
    account = pwd.getpwnam(USER)
    maps = {file: [line.split(':') for line in Path(file).read_text().splitlines() if line]
            for file in ('/etc/subuid', '/etc/subgid')}
    if all(not any(row[0] == USER for row in rows) for rows in maps.values()):
        # Explicit high UIDs do not receive automatic subordinate ranges on every distro.
        start = 1048576
        while any(start < int(row[1]) + int(row[2]) and int(row[1]) < start + 65536
                  for rows in maps.values() for row in rows):
            start += 65536
        end = start + 65535
        run('usermod', '--add-subuids', f'{start}-{end}', '--add-subgids', f'{start}-{end}', USER)
    for file in ('/etc/subuid', '/etc/subgid'):
        rows = [line.split(':') for line in Path(file).read_text().splitlines() if line.startswith(USER + ':')]
        if not rows or sum(int(row[2]) for row in rows) < 65536:
            raise ValueError('subordinate_ids_required')
    # Instance-specific limits/delegation; no changes to other user managers or global defaults.
    dropin = Path(f'/etc/systemd/system/user@{uid}.service.d')
    dropin.mkdir(exist_ok=True)
    (dropin / '50-sikkerheit-scanlab.conf').write_text(
        '[Service]\nDelegate=cpu cpuset io memory pids\nMemoryMax=2G\nCPUQuota=100%\nTasksMax=512\n')
    unit_dir = HOME_DIRECTORY / '.config/systemd/user'
    unit_dir.mkdir(parents=True, exist_ok=True)
    unit = unit_dir / 'sikkerheit-lab-docker.service'
    unit.write_text('[Unit]\nDescription=Disposable Sikkerheit rootless scanner lab\n'
                    '[Service]\nType=notify\nNotifyAccess=all\n'
                    'Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=none\n'
                    'Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false\n'
                    'ExecStart=/usr/bin/dockerd-rootless.sh --host=unix://%t/docker.sock '
                    '--bridge=none --iptables=false --ip6tables=false\n'
                    'Delegate=yes\nTasksMax=512\nRestart=no\nTimeoutStartSec=90\nTimeoutStopSec=30\n')
    for path in [HOME_DIRECTORY / '.config', HOME_DIRECTORY / '.config/systemd', unit_dir, unit]:
        os.chown(path, uid, account.pw_gid)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', f'user@{uid}.service')
    return activate(expected_neighbors)


def activate(expected_neighbors=None):
    owner = owned()
    uid = owner['uid']
    # A root qualification controller may supply its freshly recorded per-run baseline.
    # Preserve the original historical snapshot; default callers still compare against it.
    before = json.loads((STATE / 'neighbors-before.json').read_text()) if expected_neighbors is None else expected_neighbors
    unit = HOME_DIRECTORY / '.config/systemd/user/sikkerheit-lab-docker.service'
    text = unit.read_text()
    if 'Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false\n' not in text:
        # Upgrade only the owned lab unit after diagnosing network=none with detached netns.
        assert 'Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=none\n' in text
        unit.write_text(text.replace('Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=none\n',
                                    'Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=none\n'
                                    'Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false\n'))
    run('systemctl', 'start', f'user@{uid}.service')
    as_user(uid, 'systemctl', '--user', 'daemon-reload')
    as_user(uid, 'systemctl', '--user', 'start', unit.name, timeout=100)
    info = json.loads(as_user(uid, 'docker', 'info', '--format', '{{json .}}'))
    if info['OSType'] != 'linux' or 'name=rootless' not in info.get('SecurityOptions', []) \
            or info.get('CgroupVersion') != '2' or info.get('CgroupDriver') != 'systemd':
        raise ValueError('native_rootless_cgroups_required')
    if neighbors() != before:
        raise ValueError('neighbor_baseline_changed')
    assert run('loginctl', 'show-user', str(uid), '--property=Linger', '--value') == 'no'
    enabled = as_user(uid, 'systemctl', '--user', 'list-unit-files', unit.name, '--no-legend')
    assert 'enabled' not in enabled
    result = {**owner, 'activeBootstrapSha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'rootless': True, 'cgroupVersion': info['CgroupVersion'], 'cgroupDriver': info['CgroupDriver'],
              'dockerVersion': info['ServerVersion'], 'architecture': info['Architecture'],
              'network': 'none', 'daemonMemoryMaxBytes': 2147483648, 'daemonCpuQuota': 1,
              'neighborContainersPreserved': len(before), 'enabledAtBoot': False, 'lingerEnabled': False}
    (STATE / 'prepared.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'start', 'status', 'stop'))
    parser.add_argument('--install-uidmap', action='store_true')
    args = parser.parse_args()
    if args.action == 'prepare':
        result = prepare(args.install_uidmap)
    elif args.action == 'start':
        result = finish()
    else:
        owner = owned()
        if args.action == 'stop':
            run('systemctl', 'stop', f'user@{owner["uid"]}.service')
        result = {**owner, 'userManager': subprocess.run(['systemctl', 'is-active', f'user@{owner["uid"]}.service'],
                                                       capture_output=True, text=True).stdout.strip(),
                  'neighborsPreserved': neighbors() == json.loads((STATE / 'neighbors-before.json').read_text())}
    print(json.dumps(result))


if __name__ == '__main__':
    main()
