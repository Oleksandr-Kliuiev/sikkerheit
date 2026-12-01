"""Offline operator-reviewed release handoff. No upload, remote attestation, export read or runtime execution."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.package_runtime import archive_bundle
from password_audit.runtime_manifest import (DIGEST, RuntimeInputError, regular_bytes, strict_json,
    validate_manifest, verify_tree)


def require(value, code):
    if not value:
        raise RuntimeInputError(code)


def document(path, fields, schema):
    raw = regular_bytes(path, 64 * 1024)
    value = strict_json(raw)
    require(isinstance(value, dict) and set(value) == set(fields) | {'schemaVersion'}
        and value['schemaVersion'] == schema, 'runtime_release_evidence_schema')
    return value, hashlib.sha256(raw).hexdigest()


def bound(value, candidate, manifest_sha):
    require(value.get('candidateManifestSha256') == manifest_sha and value.get('sourceDigest') == candidate['sourceDigest']
        and value.get('runtimeArchiveSha256') == candidate['runtime']['archiveSha256'], 'runtime_release_evidence_binding')


def reviewed_evidence(candidate, manifest_sha, native_path, formats_path, decision_path, *, catalog, now=None):
    common = {'candidateManifestSha256', 'sourceDigest', 'runtimeArchiveSha256'}
    native, native_sha = document(native_path, common | {'runtimeVersion', 'artifactPreflightPassed', 'testsRun',
        'failures', 'errors', 'skipped', 'wizardCases', 'cleanupPassed', 'evidenceDigests'}, 'password-runtime-native-review-v1')
    formats, formats_sha = document(formats_path, common | {'applications'}, 'password-runtime-format-review-v1')
    decision, decision_sha = document(decision_path, common | {'productionDependencyApproved', 'retentionProcessApproved',
        'clientConsentRequiredEachSession', 'approvedAt', 'approvalEvidenceSha256'}, 'password-runtime-owner-decision-v1')
    for value in (native, formats, decision):
        bound(value, candidate, manifest_sha)
    require(native['runtimeVersion'] == candidate['runtime']['version'] and native['artifactPreflightPassed'] is True
        and native['cleanupPassed'] is True and type(native['testsRun']) is int and native['testsRun'] == 10
        and all(type(native[k]) is int and native[k] == 0 for k in ('failures', 'errors', 'skipped')),
        'runtime_native_qualification_missing')
    cases = {'nb', 'nn', 'en', 'cancel', 'ctrlC'}
    require(isinstance(native['wizardCases'], dict) and set(native['wizardCases']) == cases
        and all(v is True for v in native['wizardCases'].values()), 'runtime_wizard_qualification_missing')
    digests = native['evidenceDigests']
    require(isinstance(digests, dict) and set(digests) == {'preflight', 'nativeTests', 'wizardCases', 'cleanup'}
        and all(isinstance(v, str) and DIGEST.fullmatch(v) for v in digests.values()), 'runtime_native_evidence_digests_required')
    rows = formats['applications']
    require(isinstance(rows, list) and 1 <= len(rows) <= 32, 'runtime_qualified_application_required')
    applications = []
    for row in rows:
        require(isinstance(row, dict) and set(row) == {'application', 'format', 'applicationVersion', 'qualification',
            'columnsVerified', 'scopeCountsVerified', 'outputMinimized', 'evidenceSha256'}, 'runtime_format_evidence_schema')
        app = row['application']
        require(isinstance(app, str) and app in catalog and catalog[app]['format'] is not None
            and row['format'] == catalog[app]['format'] and app not in applications
            and isinstance(row['applicationVersion'], str) and re.fullmatch(r'[0-9][A-Za-z0-9 .()+_-]{0,79}', row['applicationVersion'])
            and row['qualification'] == 'real_export_qualified'
            and all(row[k] is True for k in ('columnsVerified', 'scopeCountsVerified', 'outputMinimized'))
            and isinstance(row['evidenceSha256'], str) and DIGEST.fullmatch(row['evidenceSha256']),
            'runtime_real_format_qualification_missing')
        applications.append(app)
    require(decision['productionDependencyApproved'] is True and decision['retentionProcessApproved'] is True
        and decision['clientConsentRequiredEachSession'] is True and isinstance(decision['approvalEvidenceSha256'], str)
        and DIGEST.fullmatch(decision['approvalEvidenceSha256']), 'runtime_owner_approval_missing')
    require(isinstance(decision['approvedAt'], str) and re.fullmatch(r'20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z',
        decision['approvedAt']), 'runtime_approval_time_invalid')
    try:
        approved = datetime.fromisoformat(decision['approvedAt'].replace('Z', '+00:00'))
    except ValueError:
        raise RuntimeInputError('runtime_approval_time_invalid') from None
    require(approved <= (now or datetime.now(timezone.utc)) + timedelta(minutes=5), 'runtime_approval_time_invalid')
    return {'candidateManifestSha256': manifest_sha, 'nativeEvidenceSha256': native_sha,
        'formatMatrixSha256': formats_sha, 'ownerDecisionSha256': decision_sha,
        'qualifiedApplications': sorted(applications), 'approvedAt': decision['approvedAt']}


def release(candidate_root, manifest_sha, native_path, formats_path, decision_path, output, archive=None):
    candidate = verify_tree(candidate_root, manifest_sha)
    require(not candidate['readyForRealExports'] and candidate['releaseReview'] is None, 'runtime_unreleased_candidate_required')
    catalog_raw = regular_bytes(candidate_root/'app/password_audit/catalog.json', 64*1024)
    require(hashlib.sha256(catalog_raw).hexdigest() == candidate['files']['app/password_audit/catalog.json']['sha256'],
        'runtime_frozen_catalog_required')
    catalog = strict_json(catalog_raw)
    require(isinstance(catalog, dict) and catalog and all(isinstance(key, str) and isinstance(row, dict)
        and set(row) == {'name', 'format'} and isinstance(row['name'], str)
        and row['format'] in ('chromium', 'firefox', 'apple', 'bitwarden', None) for key, row in catalog.items()),
        'runtime_frozen_catalog_required')
    review = reviewed_evidence(candidate, manifest_sha, native_path, formats_path, decision_path, catalog=catalog)
    require(not output.exists() and not output.is_symlink() and output.parent.is_dir(), 'runtime_fresh_output_required')
    if archive is not None:
        require(not archive.exists() and not archive.is_symlink() and archive.parent.is_dir() and archive != output,
            'runtime_fresh_archive_required')
    for path in (output, *(() if archive is None else (archive,))):
        for parent in (path.parent, *path.parent.parents):
            require(not parent.is_symlink(), 'runtime_link_refused')
    released = dict(candidate, gates=dict.fromkeys(candidate['gates'], True), readyForRealExports=True, releaseReview=review)
    validate_manifest(released)
    raw = (json.dumps(released, sort_keys=True, indent=2) + '\n').encode()
    released_sha = hashlib.sha256(raw).hexdigest()
    created = False
    try:
        output.mkdir(mode=0o700); created = True
        for name, expected in candidate['files'].items():
            data = regular_bytes(candidate_root/name)
            require(len(data) == expected['size'] and hashlib.sha256(data).hexdigest() == expected['sha256'],
                'runtime_candidate_changed_during_release')
            destination = output/name; destination.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
            with destination.open('xb') as stream: stream.write(data)
            destination.chmod(0o600)
        with (output/'manifest.json').open('xb') as stream: stream.write(raw)
        (output/'manifest.json').chmod(0o600)
        verify_tree(output, released_sha)
    except BaseException:
        if created:
            try: shutil.rmtree(output)
            except OSError: raise RuntimeInputError('runtime_release_cleanup_incomplete') from None
        raise
    result = {'schemaVersion': 'password-runtime-release-handoff-v1', 'manifestSha256': released_sha,
        'candidateManifestSha256': manifest_sha, 'sourceDigest': candidate['sourceDigest'],
        'qualifiedApplications': review['qualifiedApplications'], 'readyForRealExports': True,
        'trust': released['trust'], 'engagementApprovalRequiredEachSession': True,
        'remoteAttestationPerformed': False, 'serverUploadEnabled': False, 'runtimeExecuted': False}
    if archive is not None:
        result['bundleSha256'] = archive_bundle(output, archive, released_sha)
    return result


def templates(candidate_root, manifest_sha, output):
    candidate = verify_tree(candidate_root, manifest_sha)
    require(not output.exists() and not output.is_symlink() and output.parent.is_dir(), 'runtime_fresh_output_required')
    for parent in (output.parent, *output.parent.parents):
        require(not parent.is_symlink(), 'runtime_link_refused')
    common = {'candidateManifestSha256': manifest_sha, 'sourceDigest': candidate['sourceDigest'],
        'runtimeArchiveSha256': candidate['runtime']['archiveSha256']}
    records = {'native-review.json': dict(common, schemaVersion='password-runtime-native-review-v1',
        runtimeVersion=candidate['runtime']['version'], artifactPreflightPassed=False, testsRun=0, failures=0, errors=0, skipped=0,
        wizardCases=dict.fromkeys(('nb', 'nn', 'en', 'cancel', 'ctrlC'), False), cleanupPassed=False,
        evidenceDigests=dict.fromkeys(('preflight', 'nativeTests', 'wizardCases', 'cleanup'), None)),
        'format-review.json': dict(common, schemaVersion='password-runtime-format-review-v1', applications=[]),
        'owner-decision.json': dict(common, schemaVersion='password-runtime-owner-decision-v1',
            productionDependencyApproved=False, retentionProcessApproved=False, clientConsentRequiredEachSession=True,
            approvedAt=None, approvalEvidenceSha256=None)}
    output.mkdir(mode=0o700)
    for name, value in records.items():
        with (output/name).open('x', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, indent=2); stream.write('\n')
        (output/name).chmod(0o600)
    return {'templatesCreated': True, 'readyForRealExports': False, 'nativeExecutionPerformed': False,
        'approvalsGranted': False, 'files': sorted(records)}


def main(argv=None):
    class Parser(argparse.ArgumentParser):
        def error(self, message): raise RuntimeInputError('runtime_invalid_arguments')
    parser = Parser(description=__doc__)
    for name in ('candidate', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    for name in ('native-evidence', 'format-matrix', 'owner-decision'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--zip', type=Path)
    parser.add_argument('--templates', action='store_true')
    args = parser.parse_args(argv)
    if args.templates:
        require(not any((args.native_evidence, args.format_matrix, args.owner_decision, args.zip)), 'runtime_invalid_arguments')
        result = templates(args.candidate, args.manifest_sha256, args.output)
    else:
        require(all((args.native_evidence, args.format_matrix, args.owner_decision)), 'runtime_release_evidence_required')
        result = release(args.candidate, args.manifest_sha256, args.native_evidence, args.format_matrix,
            args.owner_decision, args.output, args.zip)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    try: raise SystemExit(main())
    except RuntimeInputError as error:
        print('password_runtime_failed: ' + str(error), file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, ValueError, TypeError, KeyError):
        print('password_runtime_failed: runtime_release_failed', file=sys.stderr)
        raise SystemExit(1) from None
