"""Build a closed reference catalog from hash-pinned upstream inputs; never execute downloaded code here."""
import csv
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
SCALARS = {
    '10001': ('WIN-018', 'lockoutThreshold', 'integer'),
    '10101': ('WIN-018', 'minimumPasswordLength', 'integer'),
    '10208': ('WIN-018', 'inactivitySeconds', 'integer'),
    '10230': ('WIN-018', 'uacEnabled', 'boolean'),
    '10621': ('WIN-023', 'smb1ClientEnabled', 'smb_start'),
    '10622': ('WIN-014', 'smb1ServerEnabled', 'boolean'),
}


class InvalidReference(ValueError):
    pass


def digest(path):
    if path.is_symlink() or not path.is_file(): raise InvalidReference('regular_pinned_source_required')
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(directory, lock=None):
    lock = lock or json.loads((ROOT / 'source-lock.json').read_text())
    for relative, expected in lock['files'].items():
        path = Path(relative)
        if path.is_absolute() or '..' in path.parts or digest(directory / path) != expected:
            raise InvalidReference('pinned_reference_source_changed')
    raw = (directory / lock['profile']['file']).read_text(encoding='utf-8-sig')
    rows = list(csv.DictReader(io.StringIO(raw)))
    if len(rows) != lock['profile']['rowCount']:
        raise InvalidReference('reference_catalog_changed')
    entries = []
    occurrences = Counter()
    for row in rows:
        identity = row['ID']
        if not re.fullmatch('[0-9]{1,12}', identity) or row['Method'] not in lock['profile']['methods']:
            raise InvalidReference('unsupported_reference_method')
        check, field, kind = SCALARS.get(identity, (None, None, 'none'))
        argument = None
        if row['Method'] == 'auditpol':
            check, field, kind = 'WIN-019', 'subcategories', 'audit_flags'
            argument = row['MethodArgument'].strip('{}').lower()
        elif row['Method'] == 'MpPreferenceAsr':
            check, field, kind = 'WIN-017', 'asrRules', 'asr_action'
            argument = row['MethodArgument'].lower()
        if argument is not None and not re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', argument):
            raise InvalidReference('reference_argument_changed')
        # Registry Device Guard policy is not proof of its runtime state. Unmapped source rows remain explicit.
        # Upstream v0.9.4 repeats five numeric IDs and even one exact row. Preserve their multiplicity.
        # The pinned profile and CSV identity bind each occurrence; never overwrite a duplicate by ID.
        occurrences[identity] += 1
        entries.append({'id': identity + '@' + str(occurrences[identity]), 'sourceId': identity,
                        'category': row['Category'], 'name': row['Name'],
                        'method': row['Method'], 'kind': kind, 'checkId': check, 'field': field, 'argument': argument})
    return {'schemaVersion': 'sikkerheit-hardening-reference-catalog-v1', 'toolVersion': lock['toolVersion'],
            'profileId': lock['profile']['id'], 'builds': lock['profile']['builds'], 'entries': entries}
