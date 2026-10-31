"""Read-only identity checks for a proposed experimental Linux rollback DEB.

No package is installed and no maintainer script is run. A matching package does
not establish a safe rollback or authorize changes to a system.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

MAX_PACKAGE = 128 * 1024 * 1024
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}


def command(args, pass_fds=()):
    try:
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            result = subprocess.run(args, stdout=output, stderr=errors, timeout=15, env=ENV, pass_fds=pass_fds)
            output.seek(0, os.SEEK_END)
            if output.tell() > 16384:
                return None
            output.seek(0)
            return result.returncode, output.read().decode('utf-8', errors='strict').strip()
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return None


def inspect(package, expected):
    problems = []
    if not re.fullmatch(r'[0-9a-fA-F]{64}', expected):
        problems.append('invalid_expected_sha256')
    try:
        fd = os.open(package, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (OSError, AttributeError):
        return result(['package_unavailable_or_symlink', *problems])
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > MAX_PACKAGE:
            return result(['invalid_package_type_or_size', *problems])
        if info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
            return result(['unsafe_package_owner_mode_or_links', *problems])
        digest = hashlib.sha256()
        total = 0
        while True:
            block = os.read(fd, 1024 * 1024)
            if not block:
                break
            total += len(block)
            if total > MAX_PACKAGE:
                return result(['package_changed_during_inspection', *problems])
            digest.update(block)
        if not hmac.compare_digest(digest.hexdigest(), expected.lower()):
            return result(['sha256_mismatch', *problems])
        # dpkg-deb reads the already-open file descriptor, not a re-resolved path.
        meta = command(['/usr/bin/dpkg-deb', '--field', f'/proc/self/fd/{fd}', 'Package', 'Version', 'Architecture'], (fd,))
        if meta is None or meta[0] != 0:
            return result(['package_metadata_unavailable', *problems])
        fields = {}
        for line in meta[1].splitlines():
            key, separator, value = line.partition(':')
            if not separator or key in fields:
                return result(['package_metadata_invalid', *problems])
            fields[key] = value.strip()
        if set(fields) != {'Package', 'Version', 'Architecture'} or fields['Package'] != 'sikkerheit-agent':
            return result(['wrong_package', *problems])
        arch = command(['/usr/bin/dpkg', '--print-architecture'])
        current = command(['/usr/bin/dpkg-query', '-W', '-f=${db:Status-Status} ${Version}', 'sikkerheit-agent'])
        if arch is None or arch[0] != 0 or fields['Architecture'] != arch[1]:
            problems.append('architecture_mismatch_or_unavailable')
        if current is None or current[0] != 0 or not current[1].startswith('installed '):
            problems.append('installed_version_unavailable')
        else:
            installed = current[1][len('installed '):]
            comparison = command(['/usr/bin/dpkg', '--compare-versions', fields['Version'], 'lt', installed])
            if comparison is None or comparison[0] != 0:
                problems.append('not_verified_as_downgrade')
        # Detect concurrent modifications of the same opened inode while reading.
        after = os.fstat(fd)
        if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            problems.append('package_changed_during_inspection')
        return result(problems)
    except OSError:
        return result(['package_read_failed', *problems])
    finally:
        os.close(fd)


def result(problems):
    return {'readOnly': True, 'diagnostic': 'experimental_rollback_package_identity',
            'observedConflicts': sorted(set(problems)), 'rollbackAuthorized': False,
            'unverified': ['digest_provenance', 'package_signature', 'package_path_ancestors', 'maintainer_scripts', 'payload_safety',
                           'configuration_preservation', 'systemd_lifecycle', 'race_free_execution']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', required=True, type=Path)
    parser.add_argument('--sha256', required=True, help='Expected SHA-256 from an independently trusted source')
    args = parser.parse_args()
    outcome = inspect(args.package, args.sha256)
    print(json.dumps(outcome, indent=2))
    return 2 if outcome['observedConflicts'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
