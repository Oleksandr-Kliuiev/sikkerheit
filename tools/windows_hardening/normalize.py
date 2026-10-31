"""Minimized reference rows are comparison evidence, never Sikkerheit pass/fail or proof of defaults."""
import csv
import io
import json
import re

from catalog import InvalidReference

MAXIMUM = 262144
FLAGS = {'No Auditing': (False, False), 'Success': (True, False), 'Failure': (False, True),
         'Success and Failure': (True, True)}
CSV_FIELDS = {'ID', 'Category', 'Name', 'Severity', 'Result', 'Recommended', 'TestResult',
              'SeverityFinding', 'DefaultValue', 'Filter'}


def from_csv(raw, catalog, build):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= 1048576:
        raise InvalidReference('reference_csv_size')
    try:
        text = raw.decode('utf-8-sig')
        reader = csv.DictReader(io.StringIO(text), strict=True)
        if not reader.fieldnames or len(reader.fieldnames) != len(CSV_FIELDS) or set(reader.fieldnames) != CSV_FIELDS:
            raise InvalidReference('reference_csv_fields')
        expected = {entry['id']: entry for entry in catalog['entries']}; rows = []
        identities = {}
        for entry in catalog['entries']:
            key = entry['sourceId'], entry['category'], entry['name']
            identities.setdefault(key, []).append(entry)
        for row in reader:
            if len(rows) >= len(expected) or None in row or any(v is None or len(v) > 16384 for v in row.values()) \
                    or not identities.get((row['ID'], row['Category'], row['Name'])):
                raise InvalidReference('invalid_reference_csv_row')
            entry = identities[(row['ID'], row['Category'], row['Name'])].pop(0); value = None
            text = row['Result']
            if entry['kind'] == 'audit_flags': value = text if text in FLAGS else None
            elif entry['kind'] != 'none':
                if re.fullmatch('[0-9]{1,10}', text) and int(text) <= 2147483647: value = int(text)
                elif entry['sourceId'] == '10001' and text == 'Never': value = 0
            rows.append({'id': entry['id'], 'defaultUsed': {'True': True, 'False': False}.get(row['DefaultValue']),
                         'sourceResult': row['TestResult'], 'value': value})
    except (UnicodeError, csv.Error): raise InvalidReference('invalid_reference_csv') from None
    envelope = {'schemaVersion': 'sikkerheit-hardening-reference-input-v1', 'toolVersion': catalog['toolVersion'],
                'profileId': catalog['profileId'], 'build': build, 'rows': rows}
    return normalize(json.dumps(envelope).encode(), catalog)


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise InvalidReference('duplicate_reference_property')
        result[key] = value
    return result


def fact(value, entry):
    kind = entry['kind']
    if kind == 'none':
        if value is not None: raise InvalidReference('unexpected_raw_reference_value')
        return None
    if value is None: return None
    if kind == 'audit_flags':
        if not isinstance(value, str) or value not in FLAGS: raise InvalidReference('unknown_reference_audit_value')
        success, failure = FLAGS[value]
        return {'id': entry['argument'], 'success': success, 'failure': failure}
    if type(value) is not int or not 0 <= value <= 2147483647:
        raise InvalidReference('invalid_reference_number')
    if kind == 'integer': return value
    if kind == 'boolean': return bool(value) if value in (0, 1) else None
    if kind == 'smb_start': return False if value == 4 else True if value in (0, 1, 2, 3) else None
    if kind == 'asr_action':
        action = {0: 'disabled', 1: 'block', 2: 'audit', 6: 'warn'}.get(value)
        return {'id': entry['argument'], 'action': action} if action else None
    raise InvalidReference('unsupported_reference_value_kind')


def normalize(raw, catalog):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAXIMUM:
        raise InvalidReference('reference_output_size')
    try: value = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, ValueError, RecursionError): raise InvalidReference('invalid_reference_output') from None
    if not isinstance(value, dict) or set(value) != {'schemaVersion', 'toolVersion', 'profileId', 'build', 'rows'} \
            or value['schemaVersion'] != 'sikkerheit-hardening-reference-input-v1' \
            or value['toolVersion'] != catalog['toolVersion'] or value['profileId'] != catalog['profileId'] \
            or type(value['build']) is not int or value['build'] not in catalog['builds'] \
            or not isinstance(value['rows'], list) or not 1 <= len(value['rows']) <= len(catalog['entries']):
        raise InvalidReference('reference_binding_or_coverage_invalid')
    expected = {e['id']: e for e in catalog['entries']}; received = {}
    for row in value['rows']:
        if not isinstance(row, dict) or set(row) != {'id', 'defaultUsed', 'sourceResult', 'value'} \
                or not isinstance(row['id'], str) or row['id'] not in expected or row['id'] in received \
                or row['defaultUsed'] is not None and type(row['defaultUsed']) is not bool \
                or row['sourceResult'] not in ('Passed', 'Failed'):
            raise InvalidReference('invalid_or_duplicate_reference_row')
        parsed = fact(row['value'], expected[row['id']])
        # A source's fallback can be its recommended value, including a passing inactivity limit.
        # Never promote it into an observed machine setting, even if sourceResult says Passed.
        state = 'defaulted' if row['defaultUsed'] is True else 'unverified' if row['defaultUsed'] is None else 'measured'
        # v0.9.4 MpPreferenceAsr initializes Result=DefaultValue without setting ResultDefaultValue.
        # In this pinned profile that fallback is 0. A reported disabled action cannot establish that
        # the rule actually appeared in the provider's ID/action arrays. Nonzero actions cannot be that fallback.
        if state == 'measured' and expected[row['id']]['kind'] == 'asr_action' and row['value'] == 0:
            state = 'unverified'
        received[row['id']] = {'id': row['id'], 'status': state, 'sourceResult': row['sourceResult'],
            'fact': parsed if state == 'measured' else None}
    output = []
    for identity, entry in expected.items():
        row = received.get(identity, {'id': identity, 'status': 'not_executed', 'sourceResult': None, 'fact': None})
        if entry['kind'] != 'none' and row['status'] == 'measured' and row['fact'] is None:
            row = {**row, 'status': 'unverified'}
        output.append({**row, 'checkId': entry['checkId'], 'field': entry['field']})
    coverage = {k: sum(row['status'] == k for row in output) for k in ('measured', 'defaulted', 'unverified', 'not_executed')}
    return {'schemaVersion': 'sikkerheit-hardening-reference-result-v1', 'toolVersion': value['toolVersion'],
            'profileId': value['profileId'], 'build': value['build'], 'expected': len(expected),
            'coverage': coverage, 'sourceKind': 'operator_reference', 'assessmentApplied': False,
            'complete': coverage['measured'] == len(expected), 'rows': output}
