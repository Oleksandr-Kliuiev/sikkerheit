"""Closed offline runtime inventory. A digest proves local integrity, not publisher consent."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat

SCHEMA = 'password-runtime-bundle-v2'
MAX_FILE = 32 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
DIGEST = re.compile(r'[a-f0-9]{64}')
LOCAL_TRUST = {'resultKind': 'operator_provided_local_self_report', 'resultSignature': 'unsigned',
    'csvAuthenticity': 'not_verified', 'exportFreshness': 'not_verified', 'serverUploadEnabled': False,
    'serverAssessmentApplied': False, 'remediationVerified': False, 'mfaAssessed': False}


class RuntimeInputError(ValueError):
    """Static error codes only: never include paths, data, account names or exception text."""


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise RuntimeInputError('runtime_duplicate_json_key')
            result[key] = value
        return result
    if not isinstance(raw, bytes) or len(raw) > 256 * 1024:
        raise RuntimeInputError('runtime_manifest_size')
    try:
        return json.loads(raw, object_pairs_hook=unique,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError):
        raise RuntimeInputError('runtime_invalid_json') from None


def relative_name(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 180 or '\\' in value \
            or not re.fullmatch(r'[A-Za-z0-9_./-]+', value) or value.startswith('/') \
            or any(part in ('', '.', '..') for part in value.split('/')) \
            or PurePosixPath(value).as_posix() != value:
        raise RuntimeInputError('runtime_invalid_member')
    return value


def regular_bytes(path, maximum=MAX_FILE):
    """No link resolution is accepted. Bounded public code/runtime inputs only."""
    path = Path(path)
    for ancestor in (path, *path.parents):
        entry = ancestor.lstat()
        if stat.S_ISLNK(entry.st_mode) or getattr(entry, 'st_file_attributes', 0) & 0x1400:
            raise RuntimeInputError('runtime_link_refused')
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 <= before.st_size <= maximum:
        raise RuntimeInputError('runtime_unsafe_file')
    with path.open('rb') as stream:
        raw = stream.read(maximum + 1)
    after = path.stat()
    if len(raw) > maximum or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) \
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise RuntimeInputError('runtime_input_changed')
    return raw


def validate_manifest(value):
    fields = {'schemaVersion', 'runtime', 'files', 'sourceDigest', 'gates', 'readyForRealExports', 'trust', 'releaseReview'}
    if not isinstance(value, dict) or set(value) != fields or value['schemaVersion'] != SCHEMA:
        raise RuntimeInputError('runtime_manifest_schema')
    runtime = value['runtime']
    if not isinstance(runtime, dict) or set(runtime) != {'provider', 'version', 'architecture', 'archiveSha256',
            'licenseSha256', 'sourceLockSha256', 'publisherSigstoreVerified'} \
            or runtime['provider'] != 'Python Software Foundation' or runtime['architecture'] != 'AMD64' \
            or not isinstance(runtime['version'], str) or not re.fullmatch(r'3\.14\.[1-9][0-9]?', runtime['version']) \
            or type(runtime['publisherSigstoreVerified']) is not bool:
        raise RuntimeInputError('runtime_manifest_schema')
    for field in ('archiveSha256', 'licenseSha256', 'sourceLockSha256'):
        if not isinstance(runtime[field], str) or not DIGEST.fullmatch(runtime[field]):
            raise RuntimeInputError('runtime_manifest_schema')
    gates = {'nativeConsoleQualified', 'realExportFormatsQualified', 'productionDependencyApproved', 'retentionProcessApproved'}
    if not isinstance(value['gates'], dict) or set(value['gates']) != gates \
            or any(type(v) is not bool for v in value['gates'].values()) \
            or type(value['readyForRealExports']) is not bool \
            or value['readyForRealExports'] != all(value['gates'].values()):
        raise RuntimeInputError('runtime_readiness_mismatch')
    if not isinstance(value['trust'], dict) or set(value['trust']) != set(LOCAL_TRUST) \
            or any(type(value['trust'][key]) is not type(expected) or value['trust'][key] != expected
                for key, expected in LOCAL_TRUST.items()):
        raise RuntimeInputError('runtime_local_trust_required')
    review = value['releaseReview']
    if value['readyForRealExports']:
        if not isinstance(review, dict) or set(review) != {'candidateManifestSha256', 'nativeEvidenceSha256',
                'formatMatrixSha256', 'ownerDecisionSha256', 'qualifiedApplications', 'approvedAt'} \
                or any(not isinstance(review[key], str) or not DIGEST.fullmatch(review[key]) for key in
                    ('candidateManifestSha256', 'nativeEvidenceSha256', 'formatMatrixSha256', 'ownerDecisionSha256')) \
                or not isinstance(review['approvedAt'], str) \
                or not re.fullmatch(r'20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', review['approvedAt']):
            raise RuntimeInputError('runtime_release_review_required')
        applications = review['qualifiedApplications']
        if not isinstance(applications, list) or not 1 <= len(applications) <= 32 \
                or any(not isinstance(app, str) or not re.fullmatch(r'[a-z][a-z0-9_]{0,31}', app) for app in applications) \
                or len(set(applications)) != len(applications):
            raise RuntimeInputError('runtime_release_review_required')
    elif review is not None:
        raise RuntimeInputError('runtime_release_review_required')
    files = value['files']
    if not isinstance(files, dict) or not 30 <= len(files) <= 100 or not isinstance(value['sourceDigest'], str) \
            or not DIGEST.fullmatch(value['sourceDigest']):
        raise RuntimeInputError('runtime_manifest_schema')
    seen, total = set(), 0
    for name, entry in files.items():
        relative_name(name)
        if name.casefold() in seen or name == 'manifest.json' or not isinstance(entry, dict) \
                or set(entry) != {'sha256', 'size'} or not isinstance(entry['sha256'], str) \
                or not DIGEST.fullmatch(entry['sha256']) or type(entry['size']) is not int \
                or not 0 <= entry['size'] <= MAX_FILE:
            raise RuntimeInputError('runtime_manifest_schema')
        seen.add(name.casefold())
        total += entry['size']
    required = {'runtime/python.exe', 'runtime/python314.dll', 'runtime/python314.zip', 'runtime/python314._pth',
        'runtime/LICENSE.txt', 'Run-PasswordAudit.ps1', 'app/password_audit/runtime_entry.py',
        'app/password_audit/runtime_manifest.py', 'app/password_audit/session.py',
        'notices/python-3.14.10-sbom.spdx.json'}
    if not required <= set(files) or total > MAX_TOTAL \
            or files['runtime/LICENSE.txt']['sha256'] != runtime['licenseSha256']:
        raise RuntimeInputError('runtime_manifest_schema')
    native = files.get('Sikkerheit.PasswordAudit.exe')
    if native is not None and not 1 <= native['size'] <= 2 * 1024 * 1024:
        raise RuntimeInputError('runtime_manifest_schema')
    return value


def source_digest(files):
    source = {name: row for name, row in files.items() if not name.startswith('runtime/')}
    return hashlib.sha256(json.dumps(source, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def verify_tree(root, expected_manifest_sha256):
    if not isinstance(expected_manifest_sha256, str) or not DIGEST.fullmatch(expected_manifest_sha256):
        raise RuntimeInputError('runtime_external_manifest_digest_required')
    root = Path(root)
    raw = regular_bytes(root / 'manifest.json', 256 * 1024)
    if hashlib.sha256(raw).hexdigest() != expected_manifest_sha256:
        raise RuntimeInputError('runtime_manifest_digest_mismatch')
    manifest = validate_manifest(strict_json(raw))
    actual = set()
    expected_dirs = {'.'}
    for name in manifest['files']:
        expected_dirs.update(str(p) for p in PurePosixPath(name).parents)
    # Walk only the directories derived from the closed inventory, never an unknown link/junction.
    for directory_name in sorted(expected_dirs, key=lambda name: (name.count('/'), name)):
        directory = root if directory_name == '.' else root / directory_name
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) \
                or getattr(info, 'st_file_attributes', 0) & 0x1400:
            raise RuntimeInputError('runtime_unexpected_object')
        for path in directory.iterdir():
            name = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x1400:
                raise RuntimeInputError('runtime_unexpected_object')
            if stat.S_ISDIR(info.st_mode) and name in expected_dirs:
                continue
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeInputError('runtime_unexpected_object')
            actual.add(name)
    if actual != {*manifest['files'], 'manifest.json'}:
        raise RuntimeInputError('runtime_unexpected_file')
    for name, expected in manifest['files'].items():
        raw = regular_bytes(root / name)
        if len(raw) != expected['size'] or hashlib.sha256(raw).hexdigest() != expected['sha256']:
            raise RuntimeInputError('runtime_file_digest_mismatch')
    if source_digest(manifest['files']) != manifest['sourceDigest']:
        raise RuntimeInputError('runtime_source_digest_mismatch')
    return manifest
