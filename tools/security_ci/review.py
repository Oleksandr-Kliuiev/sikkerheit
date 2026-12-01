"""Explicit review of exact non-secret locations; scanner findings remain visible. No rule/path-wide exclusions."""
import hashlib
import re

import inputs
from prepare import ROOT, require, sha
from reports import decode

REASONS = {'public_builtin_role_identifier', 'synthetic_noncredential_fixture', 'display_label_only',
           'public_key_thumbprint_fixture', 'artifact_integrity_digest'}


def load(path=None):
    value = decode((path or ROOT/'reviewed-nonsecrets.json').read_bytes())
    require(isinstance(value, dict) and set(value) == {'schemaVersion', 'entries'}
        and value['schemaVersion'] == 'sikkerheit-ci-nonsecret-review-v1'
        and isinstance(value['entries'], list) and len(value['entries']) <= 500, 'invalid_nonsecret_review')
    seen = set()
    for row in value['entries']:
        require(isinstance(row, dict) and set(row) == {'mode', 'locationFingerprint', 'fileSha256', 'lineRangeSha256', 'reasonCode'}
            and row['mode'] in ('worktree', 'git-history') and row['reasonCode'] in REASONS
            and all(isinstance(row[k], str) and re.fullmatch('[a-f0-9]{64}', row[k]) for k in
                ('locationFingerprint', 'fileSha256', 'lineRangeSha256')), 'invalid_nonsecret_review_entry')
        identity = row['mode'], row['locationFingerprint']; require(identity not in seen, 'duplicate_nonsecret_review')
        seen.add(identity)
    return value


def apply(facts, mode, snapshot, review=None):
    value = review or load(); entries = {(row['mode'], row['locationFingerprint']): row for row in value['entries']}
    for finding in facts['findings']:
        row = entries.get((mode, finding['locationFingerprint']))
        if row is None: continue
        if mode == 'worktree':
            source = snapshot/'repository'/finding['path']
            require(not source.is_symlink() and source.is_file() and source.stat().st_size <= 64*1024*1024, 'review_source_bounds')
            data = source.read_bytes()
        else:
            data = inputs.git(snapshot/'repository', 'show', finding['commit'] + ':' + finding['path'], maximum=64*1024*1024)
        lines = data.splitlines(keepends=True)
        selected = b''.join(lines[finding['startLine']-1:finding['endLine']])
        if (hashlib.sha256(data).hexdigest() == row['fileSha256'] and finding['endLine'] <= len(lines)
                and hashlib.sha256(selected).hexdigest() == row['lineRangeSha256']):
            finding['review'] = {'classification': 'non_secret', 'reasonCode': row['reasonCode'],
                'exactFileAndLineBytesBound': True}
    facts['reviewedNonSecretLocations'] = sum('review' in row for row in facts['findings'])
    return facts
