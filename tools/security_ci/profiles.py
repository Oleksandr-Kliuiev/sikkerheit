"""Closed scanner commands. Raw reports go to bounded private stdout; source scans have no writable host mount."""
import re
from prepare import require

SCANNERS = {'sbom', 'image', 'config', 'git-history', 'worktree', 'db-download'}


def scanner_argv(mode):
    require(mode in SCANNERS, 'unknown_scanner_mode')
    if mode in ('git-history', 'worktree'):
        command = ['/opt/sikkerheit-security/gitleaks', 'git' if mode == 'git-history' else 'dir',
            '--config', '/policy/gitleaks.toml', '--gitleaks-ignore-path', '/policy/empty.gitleaksignore',
            '--ignore-gitleaks-allow', '--redact=100', '--report-format', 'json', '--report-path', '-',
            '--exit-code', '23', '--timeout', '300', '--no-color', '--no-banner', '--log-level', 'error']
        if mode == 'git-history':
            # Every reachable parent is scanned, and a merge can introduce lines absent from all parents.
            # Git's default patch log omits merge diffs; first-parent comparison exposes those new lines.
            command += ['--log-opts=--all HEAD --full-history --diff-merges=first-parent --no-ext-diff --no-textconv --text']
        return command + ['/input/repository']
    common = ['/opt/sikkerheit-security/trivy', 'image' if mode in ('image', 'db-download') else mode,
        '--config=', '--disable-telemetry', '--cache-dir', '/tmp/trivy-cache' if mode == 'config' else '/cache', '--timeout', '300s']
    if mode != 'config': common += ['--no-progress']
    if mode == 'db-download': return common + ['--db-repository', 'ghcr.io/aquasecurity/trivy-db:2', '--download-db-only']
    common += ['--ignorefile=', '--ignore-policy=', '--cache-backend', 'memory', '--format', 'json']
    if mode == 'config':
        return common + ['--skip-check-update', '--include-non-failures', '/input/repository']
    common += ['--skip-db-update', '--skip-java-db-update', '--offline-scan', '--scanners', 'vuln', '--list-all-pkgs']
    return common + (['--input', '/input/image.tar'] if mode == 'image' else ['/input/sbom.json'])


def container_argv(image, mode, mounts, owner, *, uid=65532, gid=65532, cidfile=None):
    require(re.fullmatch('sha256:[a-f0-9]{64}', image) and isinstance(owner, str)
        and re.fullmatch('[a-f0-9]{32}', owner), 'exact_container_binding_required')
    require(mode in SCANNERS and type(uid) is int and type(gid) is int and uid > 0 and gid > 0, 'unprivileged_scanner_required')
    expected = {'db-download': {'/cache'}, 'config': {'/input'}, 'sbom': {'/input', '/cache'},
        'image': {'/input', '/cache'}, 'git-history': {'/input', '/policy'}, 'worktree': {'/input', '/policy'}}[mode]
    require(set(mounts) == expected, 'invalid_scanner_mount_scope')
    command = ['docker', 'run', '--rm', '--pull', 'never', '--platform', 'linux/amd64',
        '--name', 'sikkerheit-security-ci-' + owner, '--label', 'sikkerheit.security-ci.owner=' + owner,
        '--network', 'bridge' if mode == 'db-download' else 'none', '--read-only', '--cap-drop', 'ALL',
        '--user', str(uid) + ':' + str(gid), '--security-opt', 'no-new-privileges', '--pids-limit', '128',
        '--memory', '2g', '--cpus', '2', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=268435456',
        '--env', 'HOME=/tmp/sikkerheit-ci', '--env', 'GIT_CONFIG_NOSYSTEM=1', '--env', 'GIT_CONFIG_GLOBAL=/dev/null',
        '--env', 'GIT_NO_REPLACE_OBJECTS=1', '--env', 'GIT_CONFIG_COUNT=3', '--env', 'GIT_CONFIG_KEY_0=core.hooksPath',
        '--env', 'GIT_CONFIG_VALUE_0=/nonexistent', '--env', 'GIT_CONFIG_KEY_1=core.fsmonitor', '--env', 'GIT_CONFIG_VALUE_1=false',
        '--env', 'GIT_CONFIG_KEY_2=safe.directory', '--env', 'GIT_CONFIG_VALUE_2=/input/repository']
    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        command += ['--env', key + '=']
    if mode == 'db-download': command += ['--env', 'TMPDIR=/cache']
    if cidfile is not None:
        require(not cidfile.exists() and not cidfile.is_symlink(), 'new_owned_cidfile_required')
        command += ['--cidfile', str(cidfile)]
    for target, source in sorted(mounts.items()):
        source = source.resolve(strict=True)
        require((source.is_file() or source.is_dir()) and ',' not in str(source)
            and not any(ord(c) < 32 for c in str(source)), 'regular_mount_path_required')
        readonly = '' if mode == 'db-download' and target == '/cache' else ',readonly'
        command += ['--mount', 'type=bind,src=' + str(source) + ',dst=' + target + readonly]
    # Coreutils is part of the pinned SDK base. The container has a deadline even if its controller dies.
    return command + ['--entrypoint', '/usr/bin/timeout', image, '--signal=TERM', '--kill-after=10s', '330s', *scanner_argv(mode)]
