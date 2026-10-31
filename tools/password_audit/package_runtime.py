"""Prepare an offline Windows x64 qualification candidate from one pinned local PSF archive.

No download, installer, execution, pip, browser access or production dependency activation.
The published digest is delivered separately; this unsigned manifest is not server provenance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.runtime_manifest import (LOCAL_TRUST, SCHEMA, RuntimeInputError, regular_bytes, relative_name,
    source_digest, strict_json, validate_manifest, verify_tree)

HERE = Path(__file__).resolve().parent
SOURCES = ('__init__.py', 'batch.py', 'engine.py', 'local.py', 'privacy.py', 'private_output.py',
    'readers.py', 'session.py', 'session_request.py', 'catalog.json', 'session-messages.json', 'windows_acl.py', 'windows_api.py',
    'windows_files.py', 'windows_output.py', 'windows_session.py', 'runtime_entry.py', 'runtime_manifest.py',
    'tests/test_windows_native.py')
EXPECTED_ARCHIVE_SHA = '90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159'
EXPECTED_LICENSE_SHA = '935cf13e19f8c31b497d20b05d73623431a226b230c3599bc30fa3348979bc68'
EXPECTED_SBOM_SHA = 'd448c78f5fae170303d3b022d61507155e4d30e541c32bff3a4edd2b1e8dbf47'


def load_lock():
    raw = regular_bytes(HERE / 'runtime-lock.json', 64 * 1024)
    value = strict_json(raw)
    fields = {'schemaVersion', 'provider', 'version', 'architecture', 'releaseUrl', 'archiveUrl', 'archiveSha256',
        'archiveBytes', 'licenseFile', 'licenseSha256', 'license', 'publisherSigstoreVerified',
        'productionDependencyApproved', 'entries', 'upstreamSbomUrl', 'upstreamSbomSha256'}
    if not isinstance(value, dict) or set(value) != fields or value['schemaVersion'] != 'password-runtime-lock-v1' \
            or value['provider'] != 'Python Software Foundation' or value['version'] != '3.14.10' \
            or value['architecture'] != 'AMD64' or value['archiveSha256'] != EXPECTED_ARCHIVE_SHA \
            or value['licenseSha256'] != EXPECTED_LICENSE_SHA or value['licenseFile'] != 'LICENSE.txt' \
            or value['archiveUrl'] != 'https://www.python.org/ftp/python/3.14.10/python-3.14.10-embed-amd64.zip' \
            or value['releaseUrl'] != 'https://www.python.org/downloads/release/python-31410/' \
            or value['productionDependencyApproved'] is not False or value['publisherSigstoreVerified'] is not False \
            or value['upstreamSbomSha256'] != EXPECTED_SBOM_SHA \
            or value['upstreamSbomUrl'] != 'https://www.python.org/ftp/python/3.14.10/python-3.14.10-embed-amd64.zip.spdx.json' \
            or type(value['archiveBytes']) is not int or not 1_000_000 < value['archiveBytes'] < 32 * 1024 * 1024 \
            or not isinstance(value['entries'], dict) or not 30 <= len(value['entries']) <= 50:
        raise RuntimeInputError('runtime_source_lock_invalid')
    for name in value['entries']:
        relative_name(name)
        if '/' in name:
            raise RuntimeInputError('runtime_archive_flat_files_required')
    return value, hashlib.sha256(raw).hexdigest()


def amd64_pe(raw):
    if len(raw) < 64 or raw[:2] != b'MZ':
        raise RuntimeInputError('runtime_amd64_pe_required')
    offset = struct.unpack_from('<I', raw, 60)[0]
    if offset + 6 > len(raw) or raw[offset:offset + 4] != b'PE\0\0' \
            or struct.unpack_from('<H', raw, offset + 4)[0] != 0x8664:
        raise RuntimeInputError('runtime_amd64_pe_required')


def runtime_files(archive_path, lock):
    raw = regular_bytes(archive_path)
    if len(raw) != lock['archiveBytes'] or hashlib.sha256(raw).hexdigest() != lock['archiveSha256']:
        raise RuntimeInputError('runtime_archive_digest_mismatch')
    import io
    result = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        if len(infos) != len(lock['entries']) or len({i.filename.casefold() for i in infos}) != len(infos):
            raise RuntimeInputError('runtime_archive_member_mismatch')
        for info in infos:
            name = relative_name(info.filename)
            expected = lock['entries'].get(name)
            mode = info.external_attr >> 16
            if not expected or info.is_dir() or '/' in name or info.flag_bits & 1 \
                    or stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in (0, stat.S_IFREG) \
                    or info.file_size != expected['size'] or not 0 <= info.file_size <= 32 * 1024 * 1024:
                raise RuntimeInputError('runtime_archive_member_mismatch')
            content = archive.read(info)
            if hashlib.sha256(content).hexdigest() != expected['sha256']:
                raise RuntimeInputError('runtime_archive_member_digest_mismatch')
            if name.endswith(('.exe', '.dll', '.pyd')):
                amd64_pe(content)
            result['runtime/' + name] = content
    if hashlib.sha256(result['runtime/LICENSE.txt']).hexdigest() != EXPECTED_LICENSE_SHA \
            or result['runtime/python314._pth'].replace(b'\r\n', b'\n') != \
                b'python314.zip\n.\n\n# Uncomment to run site.main() automatically\n#import site\n':
        raise RuntimeInputError('runtime_license_or_isolation_mismatch')
    return result


def assemble(archive_path, output, native_launcher=None, native_launcher_sha256=None):
    """Fresh directory only, no source mutation; failed partial public candidates are removed."""
    output = Path(output)
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise RuntimeInputError('runtime_fresh_output_required')
    # Refuse linked parents before any writes; never call resolve() to hide the link.
    for ancestor in (output.parent, *output.parent.parents):
        if ancestor.is_symlink():
            raise RuntimeInputError('runtime_link_refused')
    lock, lock_sha = load_lock()
    data = runtime_files(archive_path, lock)
    for name in SOURCES:
        data['app/password_audit/' + name] = regular_bytes(HERE / name, 256 * 1024)
    data['Run-PasswordAudit.ps1'] = regular_bytes(HERE / 'Run-PasswordAudit.ps1', 64 * 1024)
    if native_launcher is not None or native_launcher_sha256 is not None:
        from password_audit.build_native_launcher import inspect_clr4
        if native_launcher is None or not isinstance(native_launcher_sha256, str) \
                or not re.fullmatch(r'[a-f0-9]{64}', native_launcher_sha256):
            raise RuntimeInputError('native_launcher_external_digest_required')
        native_bytes = regular_bytes(native_launcher, 2 * 1024 * 1024)
        if hashlib.sha256(native_bytes).hexdigest() != native_launcher_sha256:
            raise RuntimeInputError('native_launcher_digest_mismatch')
        inspect_clr4(native_bytes)
        data['Sikkerheit.PasswordAudit.exe'] = native_bytes
    sbom = regular_bytes(HERE / 'notices/python-3.14.10-sbom.spdx.json', 64 * 1024)
    if hashlib.sha256(sbom).hexdigest() != EXPECTED_SBOM_SHA:
        raise RuntimeInputError('runtime_upstream_sbom_digest_mismatch')
    data['notices/python-3.14.10-sbom.spdx.json'] = sbom
    # Do not ship development scripts, package manager, credentials, certificates or client files.
    files = {name: {'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw)} for name, raw in sorted(data.items())}
    manifest = {'schemaVersion': SCHEMA, 'runtime': {
        'provider': lock['provider'], 'version': lock['version'], 'architecture': lock['architecture'],
        'archiveSha256': lock['archiveSha256'], 'licenseSha256': lock['licenseSha256'],
        'sourceLockSha256': lock_sha, 'publisherSigstoreVerified': False},
        'files': files, 'sourceDigest': source_digest(files), 'gates': {
            'nativeConsoleQualified': False, 'realExportFormatsQualified': False,
            'productionDependencyApproved': False, 'retentionProcessApproved': False},
        'trust': LOCAL_TRUST.copy(), 'releaseReview': None, 'readyForRealExports': False}
    validate_manifest(manifest)
    raw = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode()
    manifest_sha = hashlib.sha256(raw).hexdigest()
    created = False
    try:
        output.mkdir(mode=0o700)
        created = True
        for name, content in (*data.items(), ('manifest.json', raw)):
            destination = output / name
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with destination.open('xb') as stream:
                stream.write(content)
            destination.chmod(0o600)
        verify_tree(output, manifest_sha)
    except BaseException:
        # Inputs contain only pinned public runtime/code. Cleanup touches only this newly created candidate.
        if created:
            try:
                shutil.rmtree(output)
            except OSError:
                raise RuntimeInputError('runtime_candidate_cleanup_incomplete') from None
        raise
    return {'manifestSha256': manifest_sha, 'sourceDigest': manifest['sourceDigest'],
        'runtimeVersion': lock['version'], 'fileCount': len(files), 'readyForRealExports': False,
        'downloads': False, 'runtimeExecuted': False, 'productionDependencyApproved': False}


def archive_bundle(root, destination, expected_manifest_sha):
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise RuntimeInputError('runtime_fresh_archive_required')
    for ancestor in (destination.parent, *destination.parent.parents):
        if ancestor.is_symlink():
            raise RuntimeInputError('runtime_link_refused')
    manifest = verify_tree(root, expected_manifest_sha)
    created, identity = False, None
    try:
        with destination.open('xb') as stream:
            created = True
            info = os.fstat(stream.fileno())
            identity = (info.st_dev, info.st_ino)
            with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
                for name in sorted([*manifest['files'], 'manifest.json']):
                    info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (stat.S_IFREG | 0o600) << 16
                    content = regular_bytes(Path(root) / name)
                    digest = hashlib.sha256(content).hexdigest()
                    expected = expected_manifest_sha if name == 'manifest.json' else manifest['files'][name]['sha256']
                    if digest != expected:
                        raise RuntimeInputError('runtime_candidate_changed_during_archive')
                    archive.writestr(info, content)
    except BaseException:
        if created:
            try:
                current = destination.lstat()
                if identity != (current.st_dev, current.st_ino) or not stat.S_ISREG(current.st_mode):
                    raise RuntimeInputError('runtime_archive_cleanup_incomplete')
                destination.unlink()
            except OSError:
                raise RuntimeInputError('runtime_archive_cleanup_incomplete') from None
        raise
    return hashlib.sha256(regular_bytes(destination)).hexdigest()


def main(argv=None):
    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise RuntimeInputError('runtime_invalid_arguments')
    parser = Parser(description=__doc__)
    parser.add_argument('--python-archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--zip', type=Path)
    parser.add_argument('--native-launcher', type=Path)
    parser.add_argument('--native-launcher-sha256')
    args = parser.parse_args(argv)
    if args.zip and (args.zip.exists() or args.zip.is_symlink() or args.zip == args.output
            or not args.zip.parent.is_dir()):
        raise RuntimeInputError('runtime_fresh_archive_required')
    result = assemble(args.python_archive, args.output, args.native_launcher, args.native_launcher_sha256)
    if args.zip:
        result['bundleSha256'] = archive_bundle(args.output, args.zip, result['manifestSha256'])
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except RuntimeInputError as error:
        print('password_runtime_failed: ' + str(error), file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, ValueError, TypeError, zipfile.BadZipFile, KeyError):
        print('password_runtime_failed: runtime_packaging_failed', file=sys.stderr)
        raise SystemExit(1) from None
