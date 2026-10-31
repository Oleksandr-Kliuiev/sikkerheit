"""Private immutable inputs from tracked and non-ignored files plus all reachable Git refs. No remote Git operations."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat

from execute import bounded
from prepare import require, sha

MAX_FILES = 20000
MAX_BYTES = 512 * 1024 * 1024


def git(root, *arguments, timeout=60, maximum=8*1024*1024):
    require(type(timeout) is int and 1 <= timeout <= 120 and type(maximum) is int
        and 1 <= maximum <= 64*1024*1024, 'bounded_local_git_required')
    environment = {key: value for key, value in os.environ.items() if key in ('PATH', 'SYSTEMROOT')}
    environment.update({'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
        'GIT_NO_REPLACE_OBJECTS': '1'})
    try:
        result = bounded(['git', '--no-pager', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/nonexistent',
            '-C', str(root), *arguments], timeout=timeout, maximum=maximum+256*1024, env=environment)
    except Exception:
        require(False, 'local_git_snapshot_failed')
    require(result['code'] == 0 and len(result['stdout']) <= maximum and len(result['stderr']) <= 256*1024, 'local_git_snapshot_failed')
    return result['stdout']


def names(root):
    raw = git(root, 'ls-files', '--cached', '--others', '--exclude-standard', '-z')
    try: values = raw.decode('utf-8').split('\0')
    except UnicodeError: require(False, 'utf8_source_names_required')
    require(values[-1] == '' and len(values)-1 <= MAX_FILES, 'source_file_bound')
    result = set()
    for name in values[:-1]:
        path = PurePosixPath(name)
        require(name and not path.is_absolute() and '..' not in path.parts and '\\' not in name
            and not any(ord(c) < 32 for c in name) and len(name) <= 1024, 'regular_source_name_required')
        # A tracked deletion belongs to the Git history, not the current working file snapshot.
        source = root/name
        if not source.exists() and not source.is_symlink(): continue
        result.add(name)
    require(result, 'empty_worktree_scope')
    return sorted(result)


def refs(root):
    require(git(root, 'rev-parse', '--is-shallow-repository').strip() == b'false', 'shallow_history_refused')
    head = git(root, 'rev-parse', '--verify', 'HEAD').decode().strip()
    references = git(root, 'for-each-ref', '--format=%(refname) %(objectname)').splitlines()
    return {'head': head, 'refsSha256': hashlib.sha256(b'\n'.join(sorted(references))).hexdigest()}


def worktree(root, output):
    root = root.resolve(strict=True)
    require(Path(git(root, 'rev-parse', '--show-toplevel').decode().strip()).resolve() == root, 'exact_repository_root_required')
    require(not output.exists(), 'new_source_snapshot_required')
    before_refs = refs(root); selected = names(root); output.mkdir(mode=0o700, parents=True, exist_ok=False)
    destination = output/'repository'; destination.mkdir(mode=0o700)
    manifest = {}; total = 0
    for name in selected:
        source = root/name
        # Reject symlinks, special files and Git submodules instead of following them into another scope.
        cursor = source
        while cursor != root:
            require(not cursor.is_symlink(), 'source_symlink_refused'); cursor = cursor.parent
        original = source.lstat()
        require(stat.S_ISREG(original.st_mode) and original.st_size <= 64*1024*1024, 'regular_source_file_required')
        total += original.st_size; require(total <= MAX_BYTES, 'source_bytes_bound')
        target = destination/name; target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(source, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        with os.fdopen(descriptor, 'rb') as reader, target.open('xb') as writer:
            opened = os.fstat(reader.fileno())
            require((opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) ==
                (original.st_dev, original.st_ino, original.st_size, original.st_mtime_ns), 'source_changed_before_copy')
            shutil.copyfileobj(reader, writer, length=1024*1024)
            final = os.fstat(reader.fileno())
            require((opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) ==
                (final.st_size, final.st_mtime_ns, final.st_ctime_ns), 'source_changed_during_copy')
        target.chmod(0o600); manifest[name] = sha(target)
    require(selected == names(root) and before_refs == refs(root), 'repository_changed_during_snapshot')
    # Verify source bytes again; an in-place edit or replacement after an individual copy invalidates the snapshot.
    require(all(not (root/name).is_symlink() and sha(root/name) == digest for name, digest in manifest.items()), 'source_changed_after_copy')
    value = {'schemaVersion': 'sikkerheit-ci-worktree-v1', 'head': before_refs['head'], 'refsSha256': before_refs['refsSha256'],
        'files': manifest, 'bytes': total, 'scope': 'tracked_and_nonignored_worktree_files'}
    (output/'input.json').write_text(json.dumps(value, indent=2)+'\n'); (output/'input.json').chmod(0o600)
    return value


def history(root, output):
    root = root.resolve(strict=True); before = refs(root)
    require(not output.exists(), 'new_history_snapshot_required')
    common = Path(git(root, 'rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip())
    objects = common/'objects'; entries = list(objects.rglob('*'))
    require(not objects.is_symlink() and not any(path.is_symlink() for path in entries)
        and sum(path.stat().st_size for path in entries if path.is_file()) <= MAX_BYTES, 'bounded_local_history_required')
    require(not (objects/'info/alternates').exists(), 'alternate_object_scope_refused')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    # --local copies the object store without invoking upload-pack or credential helpers; no hard links to live inputs.
    git(root, 'clone', '--mirror', '--local', '--no-hardlinks', str(root), str((output/'repository').resolve()), timeout=120)
    repository = output/'repository'
    git(repository, 'fsck', '--full', '--strict', '--no-reflogs', timeout=120)
    require(before == refs(root) and before == refs(repository), 'history_changed_during_copy')
    commits = git(repository, 'rev-list', '--all', 'HEAD').decode().splitlines()
    require(0 < len(commits) <= 100000, 'reachable_history_bound')
    value = {'schemaVersion': 'sikkerheit-ci-history-v1', **before, 'commits': sorted(set(commits)),
        'scope': 'all_reachable_refs_no_reflogs_or_dangling_objects'}
    (output/'input.json').write_text(json.dumps(value, indent=2)+'\n'); (output/'input.json').chmod(0o600)
    return value
