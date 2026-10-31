"""Read-only diagnostic for the experimental Linux configuration diversion.

This is not a rollback command or an authorization to deploy one. It never changes
files, package state or services; a clean result still leaves qualification gates open.
"""
import errno
import json
import os
from pathlib import Path
import posixpath
import stat
import subprocess

CONFIG = Path('/opt/sikkerheit/agent/appsettings.json')
DESTINATION = Path(str(CONFIG) + '.distrib')
DPKG_DIVERT = '/usr/bin/dpkg-divert'
DIVERSION_DATABASE = Path('/var/lib/dpkg/diversions')
MAX_DIVERSION_BYTES = 4 * 1024 * 1024


def check_path(path, directory):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'unavailable'
    if stat.S_ISLNK(info.st_mode):
        return 'symlink'
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        return 'wrong_type'
    if info.st_uid != 0 or info.st_mode & 0o022:
        return 'unsafe_owner_or_mode'
    if not directory and info.st_nlink != 1:
        return 'multiple_links'
    getxattr = getattr(os, 'getxattr', None)
    if getxattr is None:
        return 'acl_unverifiable'
    attributes = ('system.posix_acl_access', 'system.posix_acl_default') if directory else ('system.posix_acl_access',)
    for attribute in attributes:
        try:
            getxattr(path, attribute, follow_symlinks=False)
            return 'acl_present'
        except OSError as error:
            if error.errno != errno.ENODATA:
                return 'acl_unverifiable'
    return 'checked'


def inspect_diversion_database(config, destination, database=DIVERSION_DATABASE):
    if any(check_path(parent, True) != 'checked' for parent in reversed(database.parents)):
        return 'diversion_database_unverifiable'
    if check_path(database, False) != 'checked':
        return 'diversion_database_unverifiable'
    try:
        fd = os.open(database, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
                return 'diversion_database_unverifiable'
            data = b''
            while len(data) <= MAX_DIVERSION_BYTES:
                chunk = os.read(fd, min(65536, MAX_DIVERSION_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data += chunk
        finally:
            os.close(fd)
        if len(data) > MAX_DIVERSION_BYTES:
            return 'diversion_database_unverifiable'
        lines = data.decode('utf-8').splitlines()
        if len(lines) % 3:
            return 'diversion_database_unverifiable'
        for index in range(0, len(lines), 3):
            source, target, owner = lines[index:index + 3]
            if (not source.startswith('/') or not target.startswith('/') or not owner
                    or posixpath.normpath(source) != source or posixpath.normpath(target) != target):
                return 'diversion_database_unverifiable'
            if source in (str(config), str(destination)) or target in (str(config), str(destination)):
                return 'diversion_path_conflict'
    except (OSError, UnicodeError, AttributeError):
        return 'diversion_database_unverifiable'
    return None


def inspect(config=CONFIG, destination=DESTINATION):
    problems = []
    if os.geteuid() != 0:
        problems.append('root_inspection_required')
    # Inspect each component without resolving symlinks. This is a point-in-time
    # observation, not a lock or protection against subsequent path changes.
    for parent in reversed(config.parents):
        status = check_path(parent, True)
        if status != 'checked':
            problems.append('directory_' + status)
    status = check_path(config, False)
    if status != 'checked':
        problems.append('config_' + status)
    try:
        destination.lstat()
        problems.append('destination_exists')
    except FileNotFoundError:
        pass
    except OSError:
        problems.append('destination_unavailable')
    try:
        result = subprocess.run([DPKG_DIVERT, '--truename', str(config)], capture_output=True,
                                text=True, timeout=5, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
        if result.returncode != 0 or result.stdout.strip() != str(config):
            problems.append('existing_or_unverifiable_diversion')
    except (OSError, subprocess.TimeoutExpired):
        problems.append('existing_or_unverifiable_diversion')
    database_problem = inspect_diversion_database(config, destination)
    if database_problem is not None:
        problems.append(database_problem)
    return {'readOnly': True, 'diagnostic': 'experimental_diversion_preflight',
            'observedConflicts': sorted(set(problems)), 'rollbackAuthorized': False,
            'unverified': ['aliases_in_other_diversions', 'package_authenticity', 'systemd_lifecycle',
                           'race_free_execution', 'complete_rollback_procedure']}


def main():
    result = inspect()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    # Never signal that a rollback is ready; this diagnostic is deliberately incomplete.
    return 2 if result['observedConflicts'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
