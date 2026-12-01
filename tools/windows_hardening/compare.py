"""Compare only source-measured facts on equal scope. No registry policy/runtime substitution or score transfer."""
import re

from catalog import InvalidReference

CHECKS = {'WIN-014', 'WIN-017', 'WIN-018', 'WIN-019', 'WIN-022', 'WIN-023'}
VERSIONS = {'sikkerheit-windows-native-reference-v1': CHECKS,
            'sikkerheit-windows-native-reference-v2': CHECKS | {'WIN-025'}}


def same(left, right):
    if type(left) is not type(right): return False
    if isinstance(left, dict): return left.keys() == right.keys() and all(same(left[k], right[k]) for k in left)
    return left == right


def compare(reference, native):
    fields = {'schemaVersion', 'processArchitecture', 'localSystem', 'collectorAssemblySha256',
              'identityBound', 'installedServiceChanged', 'checks'}
    if not isinstance(native, dict) or set(native) != fields \
            or not isinstance(native['schemaVersion'], str) or native['schemaVersion'] not in VERSIONS \
            or native['processArchitecture'] != 'x64' or native['localSystem'] is not True \
            or native['identityBound'] is not False or native['installedServiceChanged'] is not False \
            or not isinstance(native['collectorAssemblySha256'], str) \
            or not re.fullmatch('[a-f0-9]{64}', native['collectorAssemblySha256']) \
            or not isinstance(native['checks'], list) or len(native['checks']) != len(VERSIONS[native['schemaVersion']]):
        raise InvalidReference('invalid_native_comparison_binding')
    checks = {}
    for check in native['checks']:
        if not isinstance(check, dict) or set(check) != {'checkId', 'collectionStatus', 'reasonCode', 'observedAt', 'evidence'} \
                or check['checkId'] not in VERSIONS[native['schemaVersion']] or check['checkId'] in checks \
                or check['collectionStatus'] not in ('collected', 'unavailable') \
                or check['collectionStatus'] == 'collected' and (check['reasonCode'] is not None or not isinstance(check['evidence'], dict)) \
                or check['collectionStatus'] == 'unavailable' and (check['evidence'] is not None or check['reasonCode'] not in
                    ('permission_denied', 'unsupported', 'collector_timeout', 'temporary_error')):
            raise InvalidReference('invalid_native_comparison_row')
        checks[check['checkId']] = check
    output = []
    for row in reference['rows']:
        if row['status'] != 'measured' or row['checkId'] is None: continue
        check = checks[row['checkId']]
        actual = check['evidence'].get(row['field']) if check['collectionStatus'] == 'collected' else None
        expected = row['fact']
        if isinstance(expected, dict):
            matches = [item for item in actual if isinstance(item, dict) and item.get('id') == expected['id']] \
                if isinstance(actual, list) else []
            actual = matches[0] if len(matches) == 1 else None
        # Missing, unreadable or wrongly typed native evidence is not a confirmed difference.
        state = 'native_unknown' if actual is None or type(actual) is not type(expected) else 'match' if same(actual, expected) else 'difference'
        output.append({'sourceRowId': row['id'], 'checkId': row['checkId'], 'field': row['field'], 'state': state})
    counts = {s: sum(row['state'] == s for row in output) for s in ('match', 'difference', 'native_unknown')}
    return {'schemaVersion': 'sikkerheit-hardening-native-comparison-v1', 'collectorAssemblySha256': native['collectorAssemblySha256'],
            'referenceProfileId': reference['profileId'], 'comparedFields': len(output), 'counts': counts,
            'assessmentApplied': False, 'differentSourceScopesNotCompared': True, 'comparisons': output}
